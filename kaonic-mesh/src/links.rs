//! One authenticated Reticulum link per trusted peer.
//!
//! Every node of our network that announces is linked: the node with the lower identity
//! hash opens the link, both use it in both directions. A fresh link carries only the
//! handshake ([`kaonic_handshake`]) until both sides have accepted each other; then it
//! carries mux packets ([`kaonic_mux`]) for the services (the VPN). A link that fails
//! authentication is closed and its peer backed off. Unprovisioned nodes have no
//! credentials and link nobody; provisioning has its own messages (`KPV1`).
//!
//! Links come back by themselves after the radio loses them. We send the keepalives and close
//! a link that stops hearing its peer; the opener then opens a new one at once and
//! keeps trying while the peer is online, without the backoff used for failed logins. A peer
//! that restarted (a new boot id) loses its old links at once, and if it is the opener, we
//! open the link instead. Of two links to one peer, the one the lower hash opened stays.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kaonic_handshake::{Credentials, Event, Handshake, Role};
use kaonic_trust::Trust;
use reticulum::destination::link::{LinkEvent, LinkEventData, LinkId, LinkStatus};
use reticulum::hash::AddressHash;
use tokio::sync::broadcast;

use crate::announce::Announced;
use crate::liveness::{Load, Step};
use crate::node::{Mesh, Peer, hex};
use crate::radio_config::Tuning;
use crate::traffic::LinkPurpose;

/// How often the manager looks for peers to link and runs handshake timers, give or take a
/// quarter: in step, two ends that cannot hear each other would open at once again and again.
const TICK: Duration = Duration::from_secs(1);
/// After a failed authentication, the first wait before trying that peer again; doubled each time.
const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// An unanswered link request is replaced by a fresh one (new keys) after this long.
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// The same through relays, longer in slow radio modes: a relay may hold on to a wrong route
/// for the old request.
const RELAYED_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// A link request and its proof on the air, with their error correction, roughly.
const OPEN_BYTES: usize = 500;
/// Round trips a link request may take: others use the channel too, and relays wait their turn.
const OPEN_PATIENCE: u64 = 12;
/// Relinking waits a random time up to this, so nodes relinking to one peer do not send at
/// once.
const RELINK_SPREAD: Duration = Duration::from_millis(1500);
/// A peer that did not answer is tried again at once twice (after `RELINK_SPREAD`), then after
/// this, doubling with each try up to `UNREACHABLE_MAX`; hearing it announce starts over.
const UNREACHABLE_FIRST: Duration = Duration::from_secs(1);
const UNREACHABLE_MAX: Duration = Duration::from_secs(16);
/// A peer that started this recently may not know us yet, so we open the link even when it
/// is the opener, after waiting a few seconds for it to: a link opened from both sides costs
/// a second setup.
const TAKEOVER_WINDOW: Duration = Duration::from_secs(60);
const TAKEOVER_AFTER: Duration = Duration::from_secs(4);
/// An offline peer we were linked to is still tried for this long, with one short attempt
/// about every `OFFLINE_RETRY`.
const REMEMBER_LINKED: Duration = Duration::from_secs(3600);
const OFFLINE_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const OFFLINE_RETRY: Duration = Duration::from_secs(30);
/// A link authenticated more than this before the peer's current start belongs to its
/// previous start and is gone. The start time is known to a second or so.
const RESTART_MARGIN: Duration = Duration::from_secs(3);
/// Links we opened that are not yet authenticated: announces that merely claim our admin
/// cannot make us send link requests to more peers than this at once.
const MAX_OPENING: usize = 16;
/// Links others opened that are not yet authenticated; past this the oldest is closed.
const MAX_IN_HANDSHAKES: usize = 64;
/// Failed peers remembered (the peer table's default size); past this the oldest is forgotten.
const MAX_FAILURES: usize = 512;

/// Reticulum's keepalive from the side that opened the link.
const KEEP_ALIVE_REQUEST: u8 = 0xFF;

/// This node's credentials and trust; None while unprovisioned.
pub struct Auth {
    pub credentials: Credentials,
    pub trust: Trust,
}

/// A mux packet from an authenticated peer.
#[derive(Clone, Debug)]
pub struct Received {
    pub peer: String,
    pub packet: Arc<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// We opened it, to this destination.
    Out(AddressHash),
    In,
}

struct Entry {
    side: Side,
    /// The peer: known when we opened the link, learnt from its AUTH when it did.
    peer: Option<String>,
    /// None until Reticulum activated the link (and we had credentials).
    handshake: Option<Handshake>,
    opened: Instant,
    /// When we last sent a keepalive on it.
    asked: Instant,
    /// Silent for so long that its path was marked in doubt.
    doubted: bool,
    /// We opened it to a peer in direct range.
    direct: bool,
}

impl Entry {
    fn new(side: Side, peer: Option<String>) -> Self {
        let now = Instant::now();
        Self { side, peer, handshake: None, opened: now, asked: now, doubted: false, direct: false }
    }
}

/// A link as `view` reads it: id, side, peer, handshake started, authenticated, opened, role.
type Snapshot = (LinkId, Side, Option<String>, bool, bool, Instant, Option<&'static str>);

/// A peer's link as the API shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkView {
    pub peer: String,
    /// The Reticulum link id, hex; empty for a peer whose last attempt failed.
    pub link_id: String,
    /// We opened it.
    pub initiator: bool,
    /// What AUTH proved the peer to be: `admin` or `node`.
    pub role: Option<&'static str>,
    /// `opening`, `authenticating`, `up`, `unreachable` (no answer), `failed` (refused).
    pub state: &'static str,
    pub rtt_ms: Option<u64>,
    pub since: Instant,
    pub detail: Option<String>,
}

struct Failure {
    count: u32,
    retry_at: Option<Instant>,
    detail: String,
    at: Instant,
    /// The peer did not answer (radio): retried soon, not backed off.
    unreachable: bool,
}

#[derive(Default)]
struct State {
    auth: Option<Auth>,
    links: HashMap<LinkId, Entry>,
    /// The authenticated link of each peer.
    up: HashMap<String, (LinkId, Instant)>,
    failures: HashMap<String, Failure>,
    /// Peers not to open a link to before the instant ([`RELINK_SPREAD`]).
    not_before: HashMap<String, Instant>,
    /// When each peer last had an authenticated link (it came up, or was lost).
    last_up: HashMap<String, Instant>,
}

/// Stores an allowlist a peer handed us (the caller's keystore).
pub type AllowlistSink = Box<dyn Fn(Vec<u8>) + Send + Sync>;

pub struct Links {
    /// Ourselves, for work spawned from `&self`.
    me: std::sync::Weak<Links>,
    mesh: Arc<Mesh>,
    state: Mutex<State>,
    received: broadcast::Sender<Received>,
    changes: broadcast::Sender<String>,
    store_allowlist: AllowlistSink,
    load: Mutex<Load>,
}

impl Links {
    /// Starts linking on `mesh`. Must run inside a tokio runtime.
    pub async fn start(mesh: Arc<Mesh>, auth: Option<Auth>, store_allowlist: AllowlistSink) -> Arc<Self> {
        let links = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            mesh: mesh.clone(),
            state: Mutex::new(State { auth, ..State::default() }),
            received: broadcast::channel(4096).0,
            changes: broadcast::channel(256).0,
            store_allowlist,
            load: Mutex::default(),
        });
        let (mut ins, mut outs) = {
            let transport = mesh.transport().lock().await;
            (transport.in_link_events(), transport.out_link_events())
        };
        let mut heard = mesh.subscribe();
        let manager = links.clone();
        tokio::spawn(async move {
            let mut next = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    event = ins.recv() => match event {
                        Ok(event) => manager.on_event(event, false).await,
                        Err(broadcast::error::RecvError::Lagged(missed)) => {
                            log::warn!("links: missed {missed} in-link events");
                            manager.reconcile().await;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    event = outs.recv() => match event {
                        Ok(event) => manager.on_event(event, true).await,
                        Err(broadcast::error::RecvError::Lagged(missed)) => {
                            log::warn!("links: missed {missed} out-link events");
                            manager.reconcile().await;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    peer = heard.recv() => match peer {
                        Ok(peer) => {
                            manager.on_heard(&peer.id).await;
                            manager.leave_weak_path(&peer).await;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    _ = tokio::time::sleep_until(next) => {
                        manager.on_tick().await;
                        next = tokio::time::Instant::now() + TICK.mul_f64(0.75 + rand::random::<f64>() / 2.0);
                    }
                }
            }
        });
        links
    }

    /// New credentials or trust (provisioned, re-provisioned, allowlist changed by the admin).
    /// Links whose peer is no longer trusted are closed.
    pub async fn set_auth(&self, mut auth: Option<Auth>) {
        let to_close = {
            let mut state = self.state.lock().expect("links lock");
            let newer = match (&state.auth, &mut auth) {
                (Some(old), Some(new)) => {
                    // Never back to an older list: a peer may have handed us a newer one since
                    // the caller read its copy. Only a list of the new root replaces it.
                    let _ = new.trust.update_allowlist(old.trust.allowlist().as_bytes());
                    new.trust.allowlist().seq() > old.trust.allowlist().seq()
                }
                _ => false,
            };
            state.auth = auth;
            if newer {
                drop(state);
                self.push_allowlist();
                state = self.state.lock().expect("links lock");
            }
            state.failures.clear();
            let State { auth, links, .. } = &mut *state;
            let mut to_close = Vec::new();
            for (id, entry) in links.iter_mut() {
                let still = match (auth.as_ref(), entry.handshake.as_mut()) {
                    (Some(auth), Some(handshake)) => handshake.recheck(&auth.trust).is_none(),
                    (None, _) => false,
                    (Some(_), None) => true,
                };
                if !still {
                    to_close.push(*id);
                }
            }
            to_close
        };
        for id in to_close {
            self.close(id, "trust changed").await;
        }
    }

    /// Peers whose authenticated link was lost and is not back, with how long ago. A peer with
    /// a link being set up again is not lost: it answered a link request, so it is there.
    pub fn lost_links(&self) -> HashMap<String, Duration> {
        let state = self.state.lock().expect("links lock");
        let answering: HashSet<&str> = state.links.values().filter(|entry| entry.handshake.is_some()).filter_map(|entry| entry.peer.as_deref()).collect();
        state.last_up.iter().filter(|(peer, _)| !state.up.contains_key(*peer) && !answering.contains(peer.as_str())).map(|(peer, at)| (peer.clone(), at.elapsed())).collect()
    }

    /// Mux packets from authenticated peers.
    pub fn subscribe(&self) -> broadcast::Receiver<Received> {
        self.received.subscribe()
    }

    /// The peer whose link changed state.
    pub fn changes(&self) -> broadcast::Receiver<String> {
        self.changes.subscribe()
    }

    /// Peers with an authenticated link.
    /// Keeps away from `peer` for `duration` while the admin provisions it: there is one outgoing
    /// link per peer, which provisioning needs alone. A link of ours to it not yet up closes now.
    pub async fn hold(&self, peer: &str, duration: Duration) {
        let opening: Vec<LinkId> = {
            let mut state = self.state.lock().expect("links lock");
            state.not_before.insert(peer.to_owned(), Instant::now() + duration);
            state.links.iter().filter(|(_, entry)| entry.peer.as_deref() == Some(peer) && matches!(entry.side, Side::Out(_)) && !authenticated(entry)).map(|(id, _)| *id).collect()
        };
        for id in opening {
            self.close(id, "held for provisioning").await;
        }
    }

    /// Links to `peer` again at once (after provisioning it).
    pub fn release(&self, peer: &str) {
        self.state.lock().expect("links lock").not_before.remove(peer);
    }

    /// The authenticated link to `peer`, if one is up.
    pub fn link_of(&self, peer: &str) -> Option<LinkId> {
        self.state.lock().expect("links lock").up.get(peer).map(|(id, _)| *id)
    }

    pub fn established(&self) -> Vec<String> {
        self.state.lock().expect("links lock").up.keys().cloned().collect()
    }

    /// Sends a mux packet to `peer` over its authenticated link. False if there is none.
    pub async fn send(&self, peer: &str, packet: &[u8]) -> bool {
        self.send_to(peer, packet, false).await
    }

    /// The same for a short packet that must not wait behind voice and bulk data.
    pub async fn send_urgent(&self, peer: &str, packet: &[u8]) -> bool {
        self.send_to(peer, packet, true).await
    }

    async fn send_to(&self, peer: &str, packet: &[u8], urgent: bool) -> bool {
        let target = {
            let state = self.state.lock().expect("links lock");
            state.up.get(peer).and_then(|(id, _)| state.links.get(id).map(|entry| (*id, entry.side)))
        };
        match target {
            Some((id, side)) => self.send_on(id, side, packet, urgent).await,
            None => false,
        }
    }

    /// Sends on exactly this link, also while stale: it has only missed keepalives.
    async fn send_on(&self, id: LinkId, side: Side, payload: &[u8], urgent: bool) -> bool {
        // Handshake messages only: the rest is most of the traffic and needs no name.
        let step = handshake_step(payload);
        if let Some(step) = step {
            self.mesh.traffic().note_sent(&id, payload.len(), step);
        }
        let transport = self.mesh.transport().lock().await;
        let link = match side {
            Side::Out(_) => transport.find_out_link(&id).await,
            Side::In => transport.find_in_link(&id).await,
        };
        let Some(link) = link else { return false };
        let packet = {
            let link = link.lock().await;
            if *link.id() != id {
                return false;
            }
            link.data_packet(payload)
        };
        match packet {
            Ok(packet) => {
                if urgent || step.is_some() {
                    self.mesh.urgent().mark(&packet);
                }
                transport.send_packet(packet).await;
                true
            }
            Err(_) => false,
        }
    }

    /// Every peer's link, for the API.
    pub async fn view(&self) -> Vec<LinkView> {
        let (entries, failures): (Vec<Snapshot>, Vec<(String, String, bool)>) = {
            let state = self.state.lock().expect("links lock");
            let entries = state
                .links
                .iter()
                .map(|(id, entry)| {
                    let up = entry.handshake.as_ref().is_some_and(Handshake::is_established);
                    let role = entry.handshake.as_ref().and_then(Handshake::peer_kind).map(|kind| match kind {
                        kaonic_trust::Peer::Admin => "admin",
                        kaonic_trust::Peer::Node => "node",
                    });
                    (*id, entry.side, entry.peer.clone(), entry.handshake.is_some(), up, entry.opened, role)
                })
                .collect();
            let failures = state.failures.iter().filter(|(_, failure)| failure.count > 0).map(|(peer, failure)| (peer.clone(), failure.detail.clone(), failure.unreachable)).collect();
            (entries, failures)
        };
        let transport = self.mesh.transport().lock().await;
        let mut views: Vec<LinkView> = Vec::new();
        for (id, side, peer, started, up, opened, role) in entries {
            let Some(peer) = peer else { continue };
            let link = match side {
                Side::Out(_) => transport.find_out_link(&id).await,
                Side::In => transport.find_in_link(&id).await,
            };
            let rtt_ms = match link {
                // zero until the initiator's RTT packet arrives (the responder does not time it)
                Some(link) => Some(link.lock().await.rtt().as_millis() as u64).filter(|rtt| *rtt > 0),
                None => None,
            };
            let state = if up { "up" } else if started { "authenticating" } else { "opening" };
            views.push(LinkView { peer, link_id: hex(&id), initiator: matches!(side, Side::Out(_)), role, state, rtt_ms: rtt_ms.filter(|_| up), since: opened, detail: None });
        }
        for (peer, detail, unreachable) in failures {
            if !views.iter().any(|view| view.peer == peer) {
                // Not answering (the radio) is not the same as refusing (credentials).
                let state = if unreachable { "unreachable" } else { "failed" };
                views.push(LinkView { peer, link_id: String::new(), initiator: false, role: None, state, rtt_ms: None, since: Instant::now(), detail: Some(detail) });
            }
        }
        views
    }

    /// Peers we should be linked to and are the opener for.
    fn wanted(&self, state: &State) -> Vec<String> {
        let Some(auth) = &state.auth else { return Vec::new() };
        let ours = auth.trust.root().identity_hash().0;
        let me = self.mesh.identity_hash();
        let now = Instant::now();
        self.mesh
            .peers()
            .into_iter()
            .filter(|peer| self.mesh.is_online(peer) || state.last_up.get(&peer.id).is_some_and(|at| at.elapsed() < REMEMBER_LINKED))
            .filter(|peer| matches!(&peer.announced, Announced::Hub(info) if info.admin_id == Some(ours)))
            // The admin blocked it: its AUTH would be refused anyway.
            .filter(|peer| kaonic_trust::IdentityHash::from_hex(&peer.id).is_none_or(|hash| !auth.trust.allowlist().is_blocked(&hash)))
            // The lower identity hash opens the link, unless the other one just started.
            .filter(|peer| me < peer.id.as_str() || self.mesh.started_of(&peer.id).is_some_and(|at| (TAKEOVER_AFTER..TAKEOVER_WINDOW).contains(&at.elapsed())))
            .filter(|peer| !state.up.contains_key(&peer.id) && !state.links.values().any(|entry| entry.peer.as_deref() == Some(peer.id.as_str())))
            .filter(|peer| state.failures.get(&peer.id).and_then(|failure| failure.retry_at).is_none_or(|at| now >= at))
            .filter(|peer| state.not_before.get(&peer.id).is_none_or(|at| now >= *at))
            .take(MAX_OPENING.saturating_sub(opening(&state.links)))
            .map(|peer| peer.id)
            .collect()
    }

    /// Asks the peer for a sign of life on a link we opened: only the opener's are answered.
    async fn keep_alive(&self, id: LinkId) {
        {
            let mut state = self.state.lock().expect("links lock");
            let Some(entry) = state.links.get_mut(&id).filter(|entry| matches!(entry.side, Side::Out(_))) else { return };
            entry.asked = Instant::now();
        }
        let transport = self.mesh.transport().lock().await;
        let Some(link) = transport.find_out_link(&id).await else { return };
        let packet = link.lock().await.keep_alive_packet(KEEP_ALIVE_REQUEST);
        transport.send_packet(packet).await;
    }

    /// Sends the keepalives that are due and closes the links that are dead, also those still
    /// authenticating: a peer lost half-way must not hold up the next link to it.
    async fn check_alive(&self) {
        let timers = self.mesh.link_timers();
        let counters = self.mesh.counters();
        let busy = self.load.lock().expect("load lock").busy(Instant::now(), counters.rx_airtime_us + counters.tx_airtime_us);
        let active: Vec<_> = {
            let state = self.state.lock().expect("links lock");
            state.links.iter().filter(|(_, entry)| entry.handshake.is_some()).map(|(id, entry)| (*id, entry.side, entry.asked, entry.doubted, entry.peer.clone())).collect()
        };
        for (id, side, asked, doubted, peer) in active {
            let silent = {
                let transport = self.mesh.transport().lock().await;
                let link = match side {
                    Side::Out(_) => transport.find_out_link(&id).await,
                    Side::In => transport.find_in_link(&id).await,
                };
                match link {
                    Some(link) => link.lock().await.elapsed(),
                    None => continue,
                }
            };
            let Step { keep_alive, doubt, dead } = timers.step(matches!(side, Side::Out(_)), silent, asked.elapsed(), busy);
            if dead {
                log::info!("links {}: {} silent for {} s{}, closing its link", &self.mesh.identity_hash()[..8], peer.as_deref().unwrap_or("a peer not known yet"), silent.as_secs(), if busy { " on a busy channel" } else { "" });
                // Its closed event does the rest, as when the peer closes it.
                let _ = self.mesh.transport().lock().await.link_close(id).await;
                continue;
            }
            if doubt != doubted {
                if let Some(entry) = self.state.lock().expect("links lock").links.get_mut(&id) {
                    entry.doubted = doubt;
                }
                if let (true, Side::Out(destination)) = (doubt, side) {
                    self.mesh.transport().lock().await.mark_path_unresponsive(&destination).await;
                }
            }
            if keep_alive {
                self.keep_alive(id).await;
            }
        }
    }

    async fn on_tick(&self) {
        self.check_alive().await;
        // Links of a peer's previous start are gone: close them now, not when they time out.
        let restarted: Vec<(LinkId, String)> = {
            let state = self.state.lock().expect("links lock");
            state
                .up
                .iter()
                .filter(|(peer, (_, since))| self.mesh.started_of(peer).is_some_and(|started| *since + RESTART_MARGIN < started))
                .map(|(peer, (id, _))| (*id, peer.clone()))
                .collect()
        };
        for (id, peer) in restarted {
            log::info!("links {}: {peer} restarted, its link {} is gone", &self.mesh.identity_hash()[..8], hex(&id));
            self.close(id, "the peer restarted").await;
        }
        let wanted = {
            let mut state = self.state.lock().expect("links lock");
            // Peers the mesh forgot are not backed off any more.
            let known: HashSet<String> = self.mesh.peers().into_iter().map(|peer| peer.id).collect();
            state.failures.retain(|peer, _| known.contains(peer));
            state.last_up.retain(|peer, at| known.contains(peer) && at.elapsed() < REMEMBER_LINKED);
            let now = Instant::now();
            state.not_before.retain(|_, at| *at > now);
            self.wanted(&state)
        };
        for peer in wanted {
            self.open(peer).await;
        }
        // Handshake resends and deadlines; links stuck opening.
        let now = Instant::now();
        let mut actions: Vec<(LinkId, Side, Vec<Event>)> = Vec::new();
        let mut stuck = Vec::new();
        let online: HashMap<String, u8> = self.mesh.peers().into_iter().filter(|peer| self.mesh.is_online(peer)).map(|peer| (peer.id, peer.hops)).collect();
        {
            let mut state = self.state.lock().expect("links lock");
            let State { auth, links, .. } = &mut *state;
            for (id, entry) in links.iter_mut() {
                let timeout = match entry.peer.as_ref().map(|peer| online.get(peer)) {
                    Some(None) => OFFLINE_OPEN_TIMEOUT,
                    Some(Some(hops)) if *hops > 0 => relayed_open_timeout(self.mesh.tuning(), *hops),
                    _ => OPEN_TIMEOUT,
                };
                match (entry.handshake.as_mut(), auth.as_ref()) {
                    (Some(handshake), Some(auth)) => actions.push((*id, entry.side, handshake.tick(&auth.trust, now))),
                    (None, _) if now.duration_since(entry.opened) > timeout => stuck.push(*id),
                    _ => {}
                }
            }
        }
        for (id, side, events) in actions {
            self.act(id, side, events).await;
        }
        for id in stuck {
            self.unreachable(id, "the link did not come up");
            self.close(id, "not activated").await;
        }
    }

    /// Whether the mesh has not heard `peer` announcing for its offline time.
    fn is_offline(&self, peer: &str) -> bool {
        self.mesh.peers().iter().find(|known| known.id == peer).is_none_or(|known| !self.mesh.is_online(known))
    }

    /// The peer announced: if we were trying to reach it, retry now with a fresh request.
    async fn on_heard(&self, peer: &str) {
        let stale_attempt = {
            let mut state = self.state.lock().expect("links lock");
            if state.failures.get(peer).is_some_and(|failure| failure.unreachable) {
                state.failures.remove(peer);
            }
            let now = Instant::now();
            // Heard for the first time or after a while: every node that heard it may link
            // now, so each waits a random moment.
            let linked = state.up.contains_key(peer) || state.links.values().any(|entry| entry.peer.as_deref() == Some(peer));
            if !linked && !state.not_before.contains_key(peer) {
                let wait = Duration::from_millis(rand::random::<u64>() % (RELINK_SPREAD.as_millis() as u64 + 1));
                state.not_before.insert(peer.to_owned(), now + wait);
            }
            state
                .links
                .iter()
                .find(|(_, entry)| entry.peer.as_deref() == Some(peer) && matches!(entry.side, Side::Out(_)) && entry.handshake.is_none() && now.duration_since(entry.opened) > Duration::from_secs(2))
                .map(|(id, _)| *id)
        };
        if let Some(id) = stale_attempt {
            log::debug!("links {}: heard {peer} while trying to reach it: a fresh request", &self.mesh.identity_hash()[..8]);
            self.spread(peer);
            self.close(id, "the peer announced").await;
        }
    }

    /// The next attempt to open a link to `peer` waits a random part of [`RELINK_SPREAD`].
    fn spread(&self, peer: &str) {
        let wait = Duration::from_millis(rand::random::<u64>() % (RELINK_SPREAD.as_millis() as u64 + 1));
        // A longer wait already set (a hold for provisioning) stays.
        let at = Instant::now() + wait;
        let mut state = self.state.lock().expect("links lock");
        let entry = state.not_before.entry(peer.to_owned()).or_insert(at);
        *entry = (*entry).max(at);
    }

    /// Moves a direct link over a weak signal to the relay its peer is now heard through, if that
    /// one is heard well. Reticulum has one link each way, so the opener closes and reopens it.
    async fn leave_weak_path(&self, peer: &Peer) {
        if peer.hops == 0 || !self.mesh.hears_weakly(&peer.id) || !peer.via.as_deref().is_some_and(|relay| self.mesh.hears_well(relay)) {
            return;
        }
        let weak = {
            let state = self.state.lock().expect("links lock");
            state.up.get(&peer.id).map(|(id, _)| *id).filter(|id| state.links.get(id).is_some_and(|entry| entry.direct))
        };
        if let Some(id) = weak {
            log::info!("links {}: {} is heard weakly, linking it through a relay", &self.mesh.identity_hash()[..8], peer.id);
            self.close(id, "a relay is heard better").await;
            self.open(peer.id.clone()).await;
        }
    }

    async fn open(&self, peer: String) {
        let Some(desc) = self.mesh.destination_of(&peer) else { return };
        let direct = self.mesh.peers().iter().any(|known| known.id == peer && known.hops == 0);
        let link = self.mesh.transport().lock().await.link(desc).await;
        let (id, active) = {
            let link = link.lock().await;
            (*link.id(), link.status() == LinkStatus::Active)
        };
        log::debug!("links {}: opening {} to {peer}", &self.mesh.identity_hash()[..8], hex(&id));
        self.mesh.traffic().tag_link(&id, LinkPurpose::Handshake, Some(&peer));
        {
            let mut state = self.state.lock().expect("links lock");
            state.links.entry(id).or_insert(Entry { direct, ..Entry::new(Side::Out(desc.address_hash), Some(peer)) });
        }
        if active {
            self.begin(id).await;
        }
    }

    /// Reticulum activated the link: start authenticating.
    async fn begin(&self, id: LinkId) {
        let started = {
            let mut state = self.state.lock().expect("links lock");
            let State { auth, links, .. } = &mut *state;
            let (Some(auth), Some(entry)) = (auth.as_ref(), links.get_mut(&id)) else { return };
            if entry.handshake.is_some() {
                return;
            }
            let (role, expected) = match entry.side {
                Side::Out(_) => (Role::Initiator, entry.peer.as_deref().and_then(kaonic_trust::IdentityHash::from_hex)),
                Side::In => (Role::Responder, None),
            };
            let mut handshake = Handshake::new(role, id.as_slice().try_into().expect("link ids are 16 bytes"), auth.credentials.clone(), expected, Instant::now());
            let events = handshake.start(&auth.trust, Instant::now());
            entry.handshake = Some(handshake);
            Some((entry.side, events))
        };
        if let Some((side, events)) = started {
            self.act(id, side, events).await;
        }
    }

    async fn on_event(&self, event: LinkEventData, out: bool) {
        let id = event.id;
        match event.event {
            LinkEvent::Activated => {
                if out || self.accept(id).await {
                    self.begin(id).await;
                }
            }
            LinkEvent::Data(payload) => {
                if !out && kaonic_handshake::is_handshake(payload.as_slice()) {
                    self.accept_missed(id).await;
                }
                self.on_data(id, payload.as_slice()).await
            }
            LinkEvent::Closed => self.on_closed(id).await,
            LinkEvent::Proof(_) | LinkEvent::RemoteIdentified(_) => {}
        }
    }

    /// Takes a link a peer opened, if we have credentials and it is not one too many.
    async fn accept(&self, id: LinkId) -> bool {
        let excess = {
            let mut state = self.state.lock().expect("links lock");
            if state.auth.is_none() {
                return false;
            }
            state.links.entry(id).or_insert(Entry::new(Side::In, None));
            self.mesh.traffic().tag_link(&id, LinkPurpose::Handshake, None);
            excess_in_handshakes(&state.links)
        };
        for old in excess {
            log::debug!("links {}: too many links authenticating, closing {}", &self.mesh.identity_hash()[..8], hex(&old));
            self.close(old, "too many links authenticating").await;
        }
        self.state.lock().expect("links lock").links.contains_key(&id)
    }

    /// The node is on the air before it handles links, so a peer's link may have come up
    /// unseen. Its first AUTH we do see takes it; otherwise the peer waits for its handshake to
    /// time out. A message left over from a link closed since does not.
    async fn accept_missed(&self, id: LinkId) {
        if self.state.lock().expect("links lock").links.contains_key(&id) {
            return;
        }
        let link = self.mesh.transport().lock().await.find_in_link(&id).await;
        let Some(link) = link else { return };
        if link.lock().await.status() == LinkStatus::Closed {
            return;
        }
        if self.accept(id).await {
            log::debug!("links {}: took link {}, which came up unseen", &self.mesh.identity_hash()[..8], hex(&id));
            self.begin(id).await;
        }
    }

    /// Reticulum closed the link.
    async fn on_closed(&self, id: LinkId) {
        self.mesh.forget_link_signal(&id);
        let (peer, was_up) = {
            let mut state = self.state.lock().expect("links lock");
            let peer = state.links.remove(&id).and_then(|entry| entry.peer);
            let mut was_up = false;
            if let Some(peer) = &peer
                && state.up.get(peer).is_some_and(|(up, _)| *up == id)
            {
                state.up.remove(peer);
                was_up = true;
            }
            (peer, was_up)
        };
        if let Some(peer) = peer {
            log::info!("links {}: link to {peer} closed", &self.mesh.identity_hash()[..8]);
            if was_up {
                self.lost(&peer).await;
            }
            let _ = self.changes.send(peer);
        }
    }

    /// The authenticated link to `peer` is gone: its path is in doubt and a new link is opened
    /// soon. Both ends announce, so a node that still hears them learns the way to each and can
    /// carry the next link, also when the lost one was direct. An end that hears nobody saves
    /// its announce: it announces anyway once it hears the air again.
    async fn lost(&self, peer: &str) {
        if !self.mesh.is_cut_off() {
            self.mesh.announce_soon();
        }
        self.spread(peer);
        self.state.lock().expect("links lock").last_up.insert(peer.to_owned(), Instant::now());
        if let Some(desc) = self.mesh.destination_of(peer) {
            self.mesh.transport().lock().await.mark_path_unresponsive(&desc.address_hash).await;
        }
    }

    /// Link events were missed: forgets links Reticulum no longer has open, so their peers
    /// are linked again.
    async fn reconcile(&self) {
        let entries: Vec<(LinkId, Side)> = self.state.lock().expect("links lock").links.iter().map(|(id, entry)| (*id, entry.side)).collect();
        let mut gone = Vec::new();
        {
            let transport = self.mesh.transport().lock().await;
            for (id, side) in entries {
                let link = match side {
                    Side::Out(_) => transport.find_out_link(&id).await,
                    Side::In => transport.find_in_link(&id).await,
                };
                let closed = match link {
                    Some(link) => link.lock().await.status() == LinkStatus::Closed,
                    None => true,
                };
                if closed {
                    gone.push(id);
                }
            }
        }
        for id in gone {
            self.on_closed(id).await;
        }
    }

    async fn on_data(&self, id: LinkId, data: &[u8]) {
        self.mesh.link_signal_proven(&id);
        if let Some(step) = handshake_step(data) {
            self.mesh.traffic().note_received(&id, data.len(), step);
        }
        if kaonic_handshake::is_handshake(data) {
            let outcome = {
                let mut state = self.state.lock().expect("links lock");
                let State { auth, links, .. } = &mut *state;
                match (auth.as_mut(), links.get_mut(&id)) {
                    (Some(auth), Some(entry)) => entry.handshake.as_mut().map(|handshake| (entry.side, handshake.receive(data, &mut auth.trust, Instant::now()))),
                    _ => None,
                }
            };
            if let Some((side, events)) = outcome {
                self.act(id, side, events).await;
            }
        } else if kaonic_mux::is_mux(data) {
            let outcome = {
                let mut state = self.state.lock().expect("links lock");
                let Some(entry) = state.links.get_mut(&id) else { return };
                let side = entry.side;
                match entry.handshake.as_mut().map(Handshake::on_traffic) {
                    Some(Ok(events)) => Ok((side, events)),
                    Some(Err(reason)) => Err(reason.to_string()),
                    None => Err("traffic before the link was activated".to_owned()),
                }
            };
            match outcome {
                Ok((side, events)) => {
                    self.act(id, side, events).await;
                    let peer = {
                        let state = self.state.lock().expect("links lock");
                        state.links.get(&id).filter(|entry| entry.handshake.as_ref().is_some_and(Handshake::is_established)).and_then(|entry| entry.peer.clone())
                    };
                    if let Some(peer) = peer {
                        let _ = self.received.send(Received { peer, packet: Arc::new(data.to_vec()) });
                    }
                }
                Err(why) => {
                    self.fail(id, &why);
                    self.close(id, &why).await;
                }
            }
        }
        // Anything else (provisioning's `KPV1`) is not ours.
    }

    async fn act(&self, id: LinkId, side: Side, events: Vec<Event>) {
        for event in events {
            match event {
                Event::Send(bytes) => {
                    self.send_on(id, side, &bytes, true).await;
                }
                Event::AllowlistUpdated => {
                    let bytes = {
                        let state = self.state.lock().expect("links lock");
                        state.auth.as_ref().map(|auth| auth.trust.allowlist().as_bytes().to_vec())
                    };
                    if let Some(bytes) = bytes {
                        log::info!("links {}: a peer gave us a newer allowlist", &self.mesh.identity_hash()[..8]);
                        (self.store_allowlist)(bytes);
                    }
                    self.recheck_all().await;
                    // Pass it on to peers that hold an older one (not the one it came from).
                    self.push_allowlist();
                }
                Event::Established { peer, .. } => {
                    let peer = peer.hash().to_hex();
                    // A second link to a peer means the first is likely dead on its side.
                    // Both sides keep the same one: the lower hash's, else the newer.
                    let outcome = {
                        let mut state = self.state.lock().expect("links lock");
                        let we_are_lower = self.mesh.identity_hash() < peer.as_str();
                        let by_lower = |side: Option<Side>| side.is_some_and(|side| matches!(side, Side::Out(_)) == we_are_lower);
                        let old = state.up.get(&peer).map(|(up, _)| *up).filter(|up| *up != id);
                        let keep_new = old.is_none_or(|old| by_lower(state.links.get(&id).map(|entry| entry.side)) || !by_lower(state.links.get(&old).map(|entry| entry.side)));
                        if keep_new {
                            state.up.insert(peer.clone(), (id, Instant::now()));
                            state.last_up.insert(peer.clone(), Instant::now());
                            state.failures.remove(&peer);
                            state.not_before.remove(&peer);
                            if let Some(entry) = state.links.get_mut(&id) {
                                entry.peer = Some(peer.clone());
                            }
                        }
                        (keep_new, old)
                    };
                    match outcome {
                        (false, _) => self.close(id, "a link to this peer is already up").await,
                        (true, old) => {
                            log::info!("links {}: {peer} authenticated ({})", &self.mesh.identity_hash()[..8], hex(&id));
                            self.mesh.traffic().tag_link(&id, LinkPurpose::Secure, Some(&peer));
                            self.mesh.link_signal(id, &peer);
                            if let Some(old) = old {
                                self.close(old, "replaced by a newer link").await;
                            }
                            let _ = self.changes.send(peer);
                        }
                    }
                }
                Event::Close(reason) => {
                    let why = reason.to_string();
                    // Anyone can open a link to us: only an authenticated one is worth a warning.
                    let was_up = self.state.lock().expect("links lock").up.values().any(|(up, _)| *up == id);
                    let level = if was_up { log::Level::Warn } else { log::Level::Debug };
                    log::log!(level, "links {}: closing {}: {why}", &self.mesh.identity_hash()[..8], hex(&id));
                    // No AUTH in time is the radio, not the peer's credentials.
                    if matches!(reason, kaonic_handshake::Reason::Timeout) {
                        self.unreachable(id, &why);
                    } else {
                        self.fail(id, &why);
                    }
                    self.close(id, &why).await;
                }
            }
        }
    }

    /// Our allowlist changed: every link sends it on if its peer holds an older one (and
    /// keeps resending until the peer has it).
    fn push_allowlist(&self) {
        let actions: Vec<(LinkId, Side, Vec<Event>)> = {
            let mut state = self.state.lock().expect("links lock");
            let State { auth, links, .. } = &mut *state;
            let Some(auth) = auth.as_ref() else { return };
            let now = Instant::now();
            links.iter_mut().filter_map(|(id, entry)| entry.handshake.as_mut().map(|handshake| (*id, entry.side, handshake.list_changed(&auth.trust, now)))).collect()
        };
        let Some(this) = self.me.upgrade() else { return };
        tokio::spawn(async move {
            for (id, side, events) in actions {
                this.act(id, side, events).await;
            }
        });
    }

    async fn recheck_all(&self) {
        let to_close: Vec<LinkId> = {
            let mut state = self.state.lock().expect("links lock");
            let State { auth, links, .. } = &mut *state;
            let Some(auth) = auth.as_ref() else { return };
            links.iter_mut().filter_map(|(id, entry)| entry.handshake.as_mut().and_then(|handshake| handshake.recheck(&auth.trust)).map(|_| *id)).collect()
        };
        for id in to_close {
            self.close(id, "revoked").await;
        }
    }

    /// Backs off the link's peer.
    fn fail(&self, id: LinkId, why: &str) {
        let mut state = self.state.lock().expect("links lock");
        let Some(peer) = state.links.get(&id).and_then(|entry| entry.peer.clone()) else { return };
        record_failure(&mut state.failures, peer, why, Instant::now(), false);
    }

    /// The peer did not answer: shown as failed and retried after a growing wait (an offline
    /// one after about [`OFFLINE_RETRY`]).
    fn unreachable(&self, id: LinkId, why: &str) {
        let peer = self.state.lock().expect("links lock").links.get(&id).and_then(|entry| entry.peer.clone());
        let Some(peer) = peer else { return };
        let offline = self.is_offline(&peer);
        let now = Instant::now();
        let mut state = self.state.lock().expect("links lock");
        record_failure(&mut state.failures, peer.clone(), why, now, true);
        if offline {
            let spread = OFFLINE_RETRY.as_millis() as u64 * (80 + rand::random::<u64>() % 41) / 100;
            if let Some(failure) = state.failures.get_mut(&peer) {
                failure.retry_at = Some(now + Duration::from_millis(spread));
            }
        }
    }

    async fn close(&self, id: LinkId, why: &str) {
        self.mesh.forget_link_signal(&id);
        let peer = {
            let mut state = self.state.lock().expect("links lock");
            let peer = state.links.remove(&id).and_then(|entry| entry.peer);
            if let Some(peer) = &peer
                && state.up.get(peer).is_some_and(|(up, _)| *up == id)
            {
                state.up.remove(peer);
            }
            peer
        };
        log::debug!("links {}: close {} ({why})", &self.mesh.identity_hash()[..8], hex(&id));
        let _ = self.mesh.transport().lock().await.link_close(id).await;
        if let Some(peer) = peer {
            let _ = self.changes.send(peer);
        }
    }
}

/// A handshake message as the traffic analyser names it; None for anything else.
fn handshake_step(data: &[u8]) -> Option<&'static str> {
    match data.first() {
        Some(&kaonic_handshake::AUTH) => Some("Handshake: AUTH"),
        Some(&kaonic_handshake::ALLOWLIST) => Some("Handshake: allowlist part"),
        Some(&kaonic_handshake::LIST_STATE) => Some("Handshake: list state"),
        _ => None,
    }
}

/// Counts a failure of `peer` and backs it off (an unreachable one only by up to
/// [`RELINK_SPREAD`]), forgetting the oldest failure past [`MAX_FAILURES`].
fn record_failure(failures: &mut HashMap<String, Failure>, peer: String, why: &str, now: Instant, unreachable: bool) {
    if !failures.contains_key(&peer) && failures.len() >= MAX_FAILURES {
        let oldest = failures.iter().min_by_key(|(_, failure)| failure.at).map(|(peer, _)| peer.clone());
        if let Some(oldest) = oldest {
            failures.remove(&oldest);
        }
    }
    let failure = failures.entry(peer).or_insert(Failure { count: 0, retry_at: None, detail: String::new(), at: now, unreachable });
    failure.count += 1;
    let wait = if unreachable {
        let grown = if failure.count <= 2 { Duration::ZERO } else { crate::backoff::Backoff::nth(UNREACHABLE_FIRST, UNREACHABLE_MAX, failure.count - 2) };
        grown + Duration::from_millis(rand::random::<u64>() % (RELINK_SPREAD.as_millis() as u64 + 1))
    } else {
        BACKOFF_FIRST.saturating_mul(1 << failure.count.min(6)).min(BACKOFF_MAX)
    };
    failure.unreachable = unreachable;
    failure.retry_at = Some(now + wait);
    failure.detail = why.to_owned();
    failure.at = now;
}

/// How long a link request through `relays` relays may stay unanswered.
fn relayed_open_timeout(tuning: Option<Tuning>, relays: u8) -> Duration {
    let round_trip = tuning.map_or(0, |tuning| tuning.airtime_us(OPEN_BYTES)) * (u64::from(relays) + 1);
    Duration::from_micros(round_trip * OPEN_PATIENCE).clamp(RELAYED_OPEN_TIMEOUT, OPEN_TIMEOUT)
}

fn authenticated(entry: &Entry) -> bool {
    entry.handshake.as_ref().is_some_and(Handshake::is_established)
}

/// Links we opened that are not authenticated yet.
fn opening(links: &HashMap<LinkId, Entry>) -> usize {
    links.values().filter(|entry| matches!(entry.side, Side::Out(_)) && !authenticated(entry)).count()
}

/// The oldest links others opened that are past [`MAX_IN_HANDSHAKES`] unauthenticated.
fn excess_in_handshakes(links: &HashMap<LinkId, Entry>) -> Vec<LinkId> {
    let mut waiting: Vec<(Instant, LinkId)> = links.iter().filter(|(_, entry)| entry.side == Side::In && !authenticated(entry)).map(|(id, entry)| (entry.opened, *id)).collect();
    let excess = waiting.len().saturating_sub(MAX_IN_HANDSHAKES);
    waiting.sort();
    waiting.into_iter().take(excess).map(|(_, id)| id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32) -> LinkId {
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        AddressHash::new(bytes)
    }

    fn entry(side: Side, opened: Instant) -> Entry {
        Entry { opened, ..Entry::new(side, None) }
    }

    #[test]
    fn failures_are_bounded_and_the_oldest_goes_first() {
        let (mut failures, now) = (HashMap::new(), Instant::now());
        for n in 0..MAX_FAILURES * 3 {
            record_failure(&mut failures, format!("peer{n}"), "no", now + Duration::from_millis(n as u64), false);
        }
        assert_eq!(failures.len(), MAX_FAILURES);
        assert!(!failures.contains_key("peer0"));
        assert!(failures.contains_key(&format!("peer{}", MAX_FAILURES * 3 - 1)));
        // A peer failing again is counted, not added.
        record_failure(&mut failures, format!("peer{}", MAX_FAILURES * 3 - 1), "again", now, false);
        assert_eq!(failures.len(), MAX_FAILURES);
        assert_eq!(failures[&format!("peer{}", MAX_FAILURES * 3 - 1)].count, 2);
    }

    #[test]
    fn slow_radio_modes_give_a_relayed_request_more_time() {
        use crate::radio_config::Modulation;
        let other = |modulation| Some(Tuning::Other(modulation));
        assert_eq!(relayed_open_timeout(None, 1), RELAYED_OPEN_TIMEOUT);
        assert_eq!(relayed_open_timeout(other(Modulation::Ofdm { mcs: 3, opt: 0 }), 3), RELAYED_OPEN_TIMEOUT);
        let slow = other(Modulation::Qpsk { fchip: 0, mode: 0 });
        assert!(relayed_open_timeout(slow, 1) > RELAYED_OPEN_TIMEOUT);
        assert!(relayed_open_timeout(slow, 2) > relayed_open_timeout(slow, 1));
        assert_eq!(relayed_open_timeout(slow, 200), OPEN_TIMEOUT);
    }

    #[test]
    fn opening_links_are_counted_and_unauthenticated_in_links_are_capped() {
        let now = Instant::now();
        let mut links = HashMap::new();
        for n in 0..5 {
            links.insert(id(n), entry(Side::Out(id(1000 + n)), now));
        }
        assert_eq!(opening(&links), 5);
        for n in 0..MAX_IN_HANDSHAKES as u32 + 10 {
            links.insert(id(100 + n), entry(Side::In, now + Duration::from_millis(u64::from(n))));
        }
        let excess = excess_in_handshakes(&links);
        assert_eq!(excess, (100..110).map(id).collect::<Vec<_>>(), "the oldest ten");
        for old in excess {
            links.remove(&old);
        }
        assert!(excess_in_handshakes(&links).is_empty());
        assert_eq!(opening(&links), 5, "in-links are not ours");
    }
}
