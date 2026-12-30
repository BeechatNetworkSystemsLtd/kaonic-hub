//! When to greet a peer (HELLO) besides the regular round. Neither side can use the VPN before it
//! heard the other's HELLO, and nothing acknowledges one: the first is often lost, as one end of a
//! new link is up a little before the other. Pure: time is passed in.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

/// A peer not heard yet is greeted again after this long, then after twice and four times as long.
const ASK_AFTER: Duration = Duration::from_secs(3);
const ASKS: u32 = 3;
/// Added to it, up to this and different for each pair and end, so greetings do not collide again.
const ASK_SPREAD_MS: u64 = 1000;
/// A greeting is not answered this soon after our own: it may be the answer to that.
const ANSWER_GAP: Duration = Duration::from_secs(2);
/// The same HELLO again sooner than this is a peer that has not heard ours.
const EARLY: Duration = Duration::from_secs(15);
/// Answers to one peer in each `ANSWERS_IN`. Where a round trip takes longer than `ANSWER_GAP`,
/// answers look like fresh greetings, and two nodes would answer each other forever.
const ANSWERS: u32 = 4;
const ANSWERS_IN: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Peer {
    sent: Option<Instant>,
    heard: Option<Instant>,
    ask_at: Option<Instant>,
    asked: u32,
    /// Answers since the first of this period.
    answered: Option<(Instant, u32)>,
}

pub struct Greetings {
    me: String,
    peers: HashMap<String, Peer>,
}

impl Greetings {
    pub fn new(me: &str) -> Self {
        Self { me: me.to_owned(), peers: HashMap::new() }
    }

    fn wait(&self, peer: &str, asked: u32) -> Duration {
        let mut hasher = DefaultHasher::new();
        (&self.me, peer, asked).hash(&mut hasher);
        ASK_AFTER * (1 << asked) + Duration::from_millis(hasher.finish() % ASK_SPREAD_MS)
    }

    /// Our HELLO goes out to `peer`, whose link is up.
    pub fn sent(&mut self, peer: &str, now: Instant) {
        let wait = self.wait(peer, 0);
        let state = self.peers.entry(peer.to_owned()).or_default();
        state.sent = Some(now);
        if state.heard.is_none() && state.ask_at.is_none() && state.asked == 0 {
            state.ask_at = Some(now + wait);
        }
    }

    /// A HELLO of `peer` arrived, with something new in it or not. Returns whether to answer.
    pub fn heard(&mut self, peer: &str, changed: bool, now: Instant) -> bool {
        let state = self.peers.entry(peer.to_owned()).or_default();
        state.ask_at = None;
        let missing_ours = match state.heard.replace(now) {
            None => true,
            Some(before) => !changed && now.duration_since(before) < EARLY,
        };
        let (since, count) = state.answered.filter(|(since, _)| now.duration_since(*since) < ANSWERS_IN).unwrap_or((now, 0));
        let answer = missing_ours && count < ANSWERS && state.sent.is_none_or(|sent| now.duration_since(sent) >= ANSWER_GAP);
        if answer {
            state.answered = Some((since, count + 1));
        }
        answer
    }

    /// Peers to greet again now, as they have not been heard.
    pub fn due(&mut self, now: Instant) -> Vec<String> {
        let due: Vec<String> = self.peers.iter().filter(|(_, state)| state.ask_at.is_some_and(|at| at <= now)).map(|(peer, _)| peer.clone()).collect();
        for peer in &due {
            let asked = self.peers[peer].asked + 1;
            let next = (asked < ASKS).then(|| now + self.wait(peer, asked));
            let state = self.peers.get_mut(peer).expect("listed above");
            (state.asked, state.ask_at) = (asked, next);
        }
        due
    }

    pub fn next(&self) -> Option<Instant> {
        self.peers.values().filter_map(|state| state.ask_at).min()
    }

    /// Forgets peers whose link is down.
    pub fn keep(&mut self, established: &[String]) {
        self.peers.retain(|peer, _| established.contains(peer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    #[test]
    fn a_lost_first_greeting_is_made_up_for_at_once() {
        let start = Instant::now();
        let (mut a, mut b) = (Greetings::new("a"), Greetings::new("b"));
        // b is not up yet: a's greeting is lost.
        a.sent("b", start);
        let up = start + secs(2);
        b.sent("a", up);
        assert!(a.heard("b", true, up), "a answers");
        a.sent("b", up);
        assert!(!b.heard("a", true, up), "b just sent its own: no endless answers");
        assert_eq!((a.next(), b.next()), (None, None));
        // The regular round and route changes are not answered.
        assert!(!a.heard("b", false, up + secs(30)));
        assert!(!a.heard("b", true, up + secs(35)));
    }

    #[test]
    fn a_slow_link_does_not_make_two_nodes_answer_each_other_forever() {
        let start = Instant::now();
        let mut ends = [Greetings::new("a"), Greetings::new("b")];
        ends[0].heard("peer", true, start);
        ends[1].heard("peer", true, start);
        // Each HELLO takes 3 s, so none looks like the answer to the one before.
        let answers = (1..).take_while(|n| ends[n % 2].heard("peer", false, start + secs(3) * *n as u32) && {
            ends[n % 2].sent("peer", start + secs(3) * *n as u32);
            *n < 100
        });
        assert!(answers.count() <= 2 * ANSWERS as usize);
    }

    #[test]
    fn a_silent_peer_is_asked_a_few_times_and_a_lost_answer_is_sent_again() {
        let start = Instant::now();
        let (mut a, mut b) = (Greetings::new("a"), Greetings::new("b"));
        a.sent("b", start);
        let mut asked = Vec::new();
        for tenth in 0..600 {
            let now = start + Duration::from_millis(tenth * 100);
            for peer in a.due(now) {
                a.sent(&peer, now);
                asked.push(tenth / 10);
            }
        }
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert!((3..=4).contains(&asked[0]) && (9..=11).contains(&asked[1]) && (21..=24).contains(&asked[2]), "{asked:?}");
        // b hears each of them, and answers each: a would not repeat it had it heard the last.
        assert!(b.heard("a", true, start));
        b.sent("a", start);
        assert!(b.heard("a", false, start + secs(3)));
        // A new link starts over.
        a.keep(&[]);
        a.sent("b", start + secs(60));
        assert!(a.next().is_some());
    }
}
