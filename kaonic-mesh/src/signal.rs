//! How well this node hears each of the nodes around it, so a path over a weak signal gives way
//! to one through a relay.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reticulum::hash::AddressHash;
use reticulum::packet::Packet;

/// An announce heard weakly waits this long before it counts, so a copy from a relay that is
/// heard well comes first and sets the path. Without one, the weak path is used.
pub const WEAK_WAIT: Duration = Duration::from_secs(2);
/// Weak announces waiting at once; past this they count at once.
pub const WEAK_WAITING_MAX: usize = 32;
/// Readings kept of each sender; the middle one counts, as single ones can be far off.
const READINGS: usize = 5;
/// Senders remembered; past this the one heard longest ago is forgotten.
const SENDERS_MAX: usize = 128;
/// Announces remembered, so a recorded one sent again does not count again.
const ANNOUNCES_MAX: usize = 256;
/// Where an announce has its random bytes, after the keys and the name.
const ANNOUNCE_RANDOM: std::ops::Range<usize> = 74..84;

/// The last readings of a sender, and when the newest came.
type Readings = HashMap<AddressHash, (VecDeque<i8>, Instant)>;

#[derive(Default)]
pub struct Signals(Mutex<State>);

#[derive(Default)]
struct State {
    /// By destination, from packets that prove who sent them.
    senders: Readings,
    /// By the relay an announce names. Nothing proves that name, so these never judge a peer.
    relays: Readings,
    announces: VecDeque<(AddressHash, Vec<u8>)>,
    links: HashMap<AddressHash, Peer>,
}

/// The other end of one of our links.
struct Peer {
    destination: AddressHash,
    /// How the link's last packet was heard, until the packet proves genuine.
    unproven: Option<i8>,
}

impl Signals {
    /// Notes how an announce was heard, and returns how its sender is heard typically: the relay
    /// that repeated it, else its owner. Only for an announce whose signature was checked.
    pub fn note_announce(&self, packet: &Packet, rssi: i8, now: Instant) -> i8 {
        let random = packet.data.as_slice().get(ANNOUNCE_RANDOM).unwrap_or_default();
        self.0.lock().expect("signals lock").note_announce(packet.destination, packet.transport, random, rssi, now)
    }

    /// How a packet on `link` was heard, straight from its other end. Counts once
    /// [`Self::link_proven`] says a packet was genuine.
    pub fn note_link(&self, link: &AddressHash, rssi: i8) {
        if let Some(peer) = self.0.lock().expect("signals lock").links.get_mut(link) {
            peer.unproven = Some(rssi);
        }
    }

    /// A packet on `link` was decrypted, so its other end sent it.
    pub fn link_proven(&self, link: &AddressHash, now: Instant) {
        let mut state = self.0.lock().expect("signals lock");
        let heard = state.links.get_mut(link).and_then(|peer| Some((peer.destination, peer.unproven.take()?)));
        if let Some((peer, rssi)) = heard {
            note(&mut state.senders, peer, rssi, now);
        }
    }

    pub fn add_link(&self, link: AddressHash, destination: AddressHash) {
        self.0.lock().expect("signals lock").links.insert(link, Peer { destination, unproven: None });
    }

    pub fn remove_link(&self, link: &AddressHash) {
        self.0.lock().expect("signals lock").links.remove(link);
    }

    /// The typical reading of `sender` so far, also from a single one.
    pub fn typical(&self, sender: &AddressHash) -> Option<i8> {
        self.0.lock().expect("signals lock").senders.get(sender).map(|(readings, _)| middle(readings))
    }

    /// The best of the last readings of `sender`, once there are enough: a link moves only when
    /// all are weak, as on a full channel some belong to other senders.
    pub fn of(&self, sender: &AddressHash) -> Option<i8> {
        let state = self.0.lock().expect("signals lock");
        state.senders.get(sender).filter(|(readings, _)| readings.len() == READINGS).and_then(|(readings, _)| readings.iter().copied().max())
    }
}

impl State {
    fn note_announce(&mut self, owner: AddressHash, relay: Option<AddressHash>, random: &[u8], rssi: i8, now: Instant) -> i8 {
        if let Some(relay) = relay {
            return note(&mut self.relays, relay, rssi, now);
        }
        if self.announces.iter().any(|(known, bytes)| *known == owner && bytes == random) {
            return self.senders.get(&owner).map_or(rssi, |(readings, _)| middle(readings));
        }
        if self.announces.len() == ANNOUNCES_MAX {
            self.announces.pop_front();
        }
        self.announces.push_back((owner, random.to_vec()));
        note(&mut self.senders, owner, rssi, now)
    }
}

/// Adds a reading of `sender` and returns its typical one.
fn note(all: &mut Readings, sender: AddressHash, rssi: i8, now: Instant) -> i8 {
    let (readings, at) = all.entry(sender).or_insert_with(|| (VecDeque::new(), now));
    *at = now;
    if readings.len() == READINGS {
        readings.pop_front();
    }
    readings.push_back(rssi);
    let typical = middle(readings);
    if all.len() > SENDERS_MAX
        && let Some(oldest) = all.iter().min_by_key(|(_, (_, at))| *at).map(|(sender, _)| *sender)
    {
        all.remove(&oldest);
    }
    typical
}

/// The middle reading, the better of the two for an even number.
fn middle(readings: &VecDeque<i8>) -> i8 {
    let mut sorted: Vec<i8> = readings.iter().copied().collect();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_low_readings_do_not_count_but_most_do() {
        let (signals, now) = (Signals::default(), Instant::now());
        let [sender, link] = [1, 2].map(|n| AddressHash::new([n; 16]));
        let mut nonce = 0u32;
        let mut note = |sender, rssi, now| {
            nonce += 1;
            signals.0.lock().unwrap().note_announce(sender, None, &nonce.to_be_bytes(), rssi, now)
        };
        assert_eq!(note(sender, -60, now), -60);
        assert_eq!(note(sender, -108, now), -60);
        assert_eq!(signals.of(&sender), None, "too few to be sure");
        assert_eq!(note(sender, -61, now), -61);
        let hear = |rssi| {
            signals.note_link(&link, rssi);
            signals.link_proven(&link, now);
        };
        for _ in 0..READINGS {
            hear(-100);
        }
        assert_eq!(signals.of(&sender), None, "not our link");
        signals.add_link(link, sender);
        for _ in 0..READINGS {
            signals.note_link(&link, -100);
        }
        assert_eq!(signals.of(&sender), None, "anyone could have sent these");
        hear(-100);
        signals.link_proven(&link, now);
        assert_eq!(signals.of(&sender), None, "one reading counts once");
        hear(-101);
        assert_eq!(signals.of(&sender), Some(-60), "one good reading keeps the link");
        for _ in 0..READINGS {
            hear(-101);
        }
        assert_eq!(signals.of(&sender), Some(-101));
        for n in 0..=SENDERS_MAX as u8 {
            note(AddressHash::new([n.wrapping_add(2); 16]), -50, now + Duration::from_secs(1));
        }
        assert_eq!(signals.of(&sender), None, "the oldest is forgotten");
    }

    #[test]
    fn neither_recorded_announces_nor_a_relays_name_make_a_neighbour_weak() {
        let (signals, now) = (Signals::default(), Instant::now());
        let [owner, other] = [1, 2].map(|n| AddressHash::new([n; 16]));
        let hear = |of, relay, random: u8, rssi| signals.0.lock().unwrap().note_announce(of, relay, &[random], rssi, now);
        for random in 0..READINGS as u8 {
            hear(owner, None, random, -60);
        }
        for _ in 0..20 {
            assert_eq!(hear(owner, None, 0, -110), -60, "sent again");
            hear(other, Some(owner), 9, -110);
        }
        assert_eq!(signals.of(&owner), Some(-60));
    }
}
