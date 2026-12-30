//! When a link gets a keepalive and when it counts as dead. The mesh decides this itself;
//! Reticulum carries the packets and closes a link only much later, as a safety net.
//!
//! On a busy channel keepalives get lost although the peer is there, so a silent link is asked
//! more often and given longer.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Silence after which the peer's path is in doubt and it is asked more often, past the
/// keepalive interval.
const DOUBT_AFTER: Duration = Duration::from_secs(2);
/// How often a silent link is asked, on a quiet and on a busy channel.
const ASK_EVERY: Duration = Duration::from_secs(2);
const ASK_EVERY_BUSY: Duration = Duration::from_secs(1);
/// How long a link may stay silent on a busy channel.
const DEAD_BUSY: Duration = Duration::from_secs(60);
/// The side that only answers waits this much longer, so the opener closes first.
const ANSWERER_EXTRA: Duration = Duration::from_secs(4);
/// The channel is busy when frames filled this part of the last `BUSY_WINDOW`, in percent.
const BUSY_PCT: u64 = 30;
const BUSY_WINDOW: Duration = Duration::from_secs(10);

/// The timers of a link on a quiet channel.
#[derive(Clone, Copy, Debug)]
pub struct Timers {
    pub keep: Duration,
    pub dead: Duration,
}

/// What a link needs now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub keep_alive: bool,
    /// The peer's path is in doubt.
    pub doubt: bool,
    pub dead: bool,
}

impl Timers {
    /// For a link that heard its peer `silent` ago and sent a keepalive `asked` ago. Only the
    /// opener asks: Reticulum answers its keepalives, not the other side's.
    pub fn step(&self, opener: bool, silent: Duration, asked: Duration, busy: bool) -> Step {
        let dead = if busy { self.dead.max(DEAD_BUSY) } else { self.dead } + if opener { Duration::ZERO } else { ANSWERER_EXTRA };
        if silent > dead {
            return Step { dead: true, ..Step::default() };
        }
        let doubt = opener && silent > self.keep + DOUBT_AFTER;
        let every = match (doubt, busy) {
            (false, _) => self.keep,
            (true, false) => ASK_EVERY,
            (true, true) => ASK_EVERY_BUSY,
        };
        Step { keep_alive: opener && asked >= every, doubt, dead: false }
    }
}

/// How full the channel has been, from the radio's running total of time on air.
#[derive(Default)]
pub struct Load {
    samples: VecDeque<(Instant, u64)>,
}

impl Load {
    /// Takes the total so far, in microseconds; true if the channel is busy.
    pub fn busy(&mut self, now: Instant, airtime_us: u64) -> bool {
        while self.samples.front().is_some_and(|(at, _)| now.duration_since(*at) > BUSY_WINDOW) {
            self.samples.pop_front();
        }
        self.samples.push_back((now, airtime_us));
        let (since, before) = self.samples[0];
        let window = now.duration_since(since).as_micros() as u64;

        // One frame in the first moments says nothing yet.
        window >= 1_000_000 && airtime_us.saturating_sub(before) * 100 >= window * BUSY_PCT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);
    const TIMERS: Timers = Timers { keep: Duration::from_secs(10), dead: Duration::from_secs(20) };

    #[test]
    fn a_heard_link_gets_a_keepalive_per_interval() {
        assert_eq!(TIMERS.step(true, S, S * 9, false), Step::default());
        assert_eq!(TIMERS.step(true, S, S * 10, false), Step { keep_alive: true, ..Step::default() });
        assert!(!TIMERS.step(false, S, S * 100, false).keep_alive, "only the opener asks");
    }

    #[test]
    fn a_silent_link_is_asked_more_often_and_lives_longer_on_a_busy_channel() {
        assert_eq!(TIMERS.step(true, S * 13, S, false), Step { doubt: true, ..Step::default() });
        assert!(TIMERS.step(true, S * 13, S * 2, false).keep_alive);
        assert!(TIMERS.step(true, S * 13, S, true).keep_alive);
        assert!(TIMERS.step(true, S * 21, S, false).dead);
        assert!(!TIMERS.step(true, S * 59, S, true).dead);
        assert!(TIMERS.step(true, S * 61, S, true).dead);
        assert!(!TIMERS.step(false, S * 23, S, false).dead, "the opener closes first");
        assert!(TIMERS.step(false, S * 25, S, false).dead);
    }

    #[test]
    fn load_counts_the_last_seconds_only() {
        let (mut load, start) = (Load::default(), Instant::now());
        assert!(!load.busy(start, 5_000_000), "nothing to compare with");
        assert!(!load.busy(start + S * 5, 5_100_000));
        assert!(load.busy(start + S * 10, 9_000_000));
        assert!(!load.busy(start + S * 30, 9_000_000), "quiet again");
    }
}
