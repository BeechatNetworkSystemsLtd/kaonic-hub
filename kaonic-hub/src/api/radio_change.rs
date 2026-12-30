//! Changing the mesh band on every node, over the nodes' authenticated links (mux control
//! stream 4). New settings are saved only once confirmed, so a restart midway comes back on
//! settings that worked.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use kaonic_mesh::announce::Announced;
use kaonic_mesh::node::Peer;
use kaonic_mesh::radio_config::{self, BandConfig, Modulation};
use kaonic_mesh::radio_switch::{self, Action, CancelReason, Change, Follower, Message, NodeAction, Outcome, PlanError, Stage};
use kaonic_mux::Kind;
use serde_json::{json, Value};

use super::radio_bands::{self, Band, STREAM_RADIO};
use crate::app::App;
use crate::error::{ApiError, ApiResult};

/// The newest hub that may not know this protocol: such a node also gets `KRC1`.
const OLDER_THAN: (u32, u32, u32) = (0, 3, 2);
/// A finished change stays in the band's view this long.
const KEEP_RESULT: Duration = Duration::from_secs(600);
/// Settings key: each node's last known mesh band, a JSON object by node id.
const NODES_KEY: &str = "radio.nodes";

/// What a node is last known to run on its mesh band, and how that is known.
pub(crate) struct Known {
    pub peer: String,
    /// The band's configuration as the API shows it.
    pub config: Value,
    /// `confirmed`, `stayed` (missed or went back from a change), `assumed` (an older hub that
    /// cannot confirm) or `reported` (by the node).
    pub source: &'static str,
    pub change_id: Option<String>,
}

/// Records what nodes run, to fix by hand a node a change left behind.
pub(crate) async fn remember(app: &App, known: Vec<Known>) {
    if known.is_empty() {
        return;
    }
    let ts_ms = crate::clock::now_ms();
    let result = app
        .store
        .call(move |c| {
            let mut all: serde_json::Map<String, Value> = kaonic_store::settings::get(c, NODES_KEY)?.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
            for entry in known {
                all.insert(entry.peer, json!({ "config": entry.config, "source": entry.source, "change_id": entry.change_id, "ts_ms": ts_ms }));
            }
            kaonic_store::settings::set(c, NODES_KEY, &Value::Object(all).to_string())
        })
        .await;
    if let Err(error) = result {
        log::warn!("radio: could not record what the nodes run: {error}");
    }
}

/// Every node's last known mesh band settings, by node id.
pub(crate) async fn last_known(app: &App) -> HashMap<String, Value> {
    let text = app.store.call(|c| kaonic_store::settings::get(c, NODES_KEY)).await.ok().flatten();
    text.and_then(|text| serde_json::from_str::<serde_json::Map<String, Value>>(&text).ok()).map(|all| all.into_iter().collect()).unwrap_or_default()
}

/// What each node of a finished change runs now, as far as the admin can tell.
fn outcome_per_node(change: &Change) -> Vec<Known> {
    let kept = change.stage == Stage::Done(Outcome::Kept);
    let id = Some(format!("{:08x}", change.id));
    let next = radio_bands::config_view(&change.next);
    let previous = radio_bands::config_view(&change.previous);
    change
        .targets
        .iter()
        .map(|(peer, target)| {
            let stranded = !kept && target.confirm == Some(radio_switch::AckStatus::Accepted) && target.cancel.is_none();
            let (config, source) = if stranded {
                // Told to keep the change, then never answered that it was called off.
                (next.clone(), "confirmed")
            } else if target.legacy && change.is_hard() && change.stage == Stage::Done(Outcome::Reverted) {
                // It switched, keeps what it hears anything on, and knows no way back.
                (next.clone(), "assumed")
            } else if !kept {
                (previous.clone(), "stayed")
            } else if target.confirm == Some(radio_switch::AckStatus::Accepted) {
                (next.clone(), "confirmed")
            } else if target.legacy && change.is_hard() {
                (next.clone(), "assumed")
            } else {
                (previous.clone(), "stayed")
            };
            Known { peer: peer.clone(), config, source, change_id: id.clone() }
        })
        .collect()
}

struct Run {
    band: &'static Band,
    change: Change,
    /// Packets heard on the mesh band when this device switched.
    rx_at_switch: Option<u64>,
    finished: Option<(Instant, i64)>,
    codenames: HashMap<String, String>,
    /// Our nodes on the air without a link, which the change does not reach: id and codename.
    unreached: Vec<(String, String)>,
}

static RUN: Mutex<Option<Run>> = Mutex::new(None);
/// This node's admin (refreshed now and then), and when anything from it last arrived over its
/// link: a packet, or the link coming up. Heard after a switch and still linked, it confirms it.
struct AdminSeen {
    id: Option<String>,
    looked_up: Option<Instant>,
    link_up: bool,
    heard: Option<Instant>,
}

static ADMIN_SEEN: Mutex<AdminSeen> = Mutex::new(AdminSeen { id: None, looked_up: None, link_up: false, heard: None });

/// Notes a packet from `peer` over its link (called for every packet received).
pub(super) fn note_packet(peer: &str) {
    let mut seen = ADMIN_SEEN.lock().expect("admin seen lock");
    if seen.id.as_deref() == Some(peer) {
        seen.heard = Some(Instant::now());
    }
}

/// Keeps the admin's id current and notes its link coming up.
async fn watch_admin(app: &App) {
    let stale = ADMIN_SEEN.lock().expect("admin seen lock").looked_up.is_none_or(|at| at.elapsed() >= Duration::from_secs(60));
    if stale {
        let id = crate::api::our_admin(app).await.ok().flatten();
        let mut seen = ADMIN_SEEN.lock().expect("admin seen lock");
        seen.id = id;
        seen.looked_up = Some(Instant::now());
    }
    let id = ADMIN_SEEN.lock().expect("admin seen lock").id.clone();
    let up = id.as_ref().is_some_and(|id| app.links.get().is_some_and(|links| links.established().contains(id)));
    let mut seen = ADMIN_SEEN.lock().expect("admin seen lock");
    if up && !seen.link_up {
        seen.heard = Some(Instant::now());
    }
    seen.link_up = up;
}

/// Serializes ticks, so the loop, a start and a cancel never write the radio at once.
static TICKING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static FOLLOWER: Mutex<Option<(Follower, &'static Band)>> = Mutex::new(None);

/// Whether this node holds a change from its admin.
pub(super) fn following() -> bool {
    FOLLOWER.lock().expect("radio follower lock").as_ref().is_some_and(|(follower, _)| follower.current().is_some())
}

/// Whether a change of the mesh band on every node is under way, here as admin or as a node.
pub(super) fn busy() -> bool {
    let admin = RUN.lock().expect("radio change lock").as_ref().is_some_and(|run| !run.change.is_done());
    let node = FOLLOWER.lock().expect("radio follower lock").as_ref().is_some_and(|(follower, _)| follower.current().is_some());
    admin || node
}

fn older(version: &str) -> bool {
    let mut parts = version.split(['.', '-', '+']).map(|part| part.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor), Some(patch)) => (major, minor, patch) <= OLDER_THAN,
        _ => true,
    }
}

async fn send(app: &App, peer: &str, payload: Vec<u8>) -> bool {
    let mut queue = VecDeque::from([kaonic_mux::Message { kind: Kind::Control, stream: STREAM_RADIO, payload }]);
    let (Some(packet), _) = kaonic_mux::pack(&mut queue, 799) else { return false };
    match app.links.get() {
        Some(links) => links.send_urgent(peer, &packet).await,
        None => false,
    }
}

async fn audit(app: &App, action: &'static str, detail: String) {
    let stamp = crate::clock::now();
    let _ = app.store.call(move |c| kaonic_store::audit::record(c, stamp, "admin", action, &detail)).await;
}

async fn round_trips(app: &App) -> HashMap<String, Duration> {
    let Some(links) = app.links.get() else { return HashMap::new() };
    links.view().await.into_iter().filter_map(|link| Some((link.peer, Duration::from_millis(link.rtt_ms?)))).collect()
}

/// The nodes of the network `admin_id` runs that are on the air without a secure link, as
/// (id, codename): a change does not reach them, and they stay on the old settings.
fn unreached<'a>(online: impl Iterator<Item = &'a Peer>, targets: &[String], admin_id: Option<[u8; 16]>) -> Vec<(String, String)> {
    online
        .filter(|peer| !targets.contains(&peer.id))
        .filter_map(|peer| match &peer.announced {
            Announced::Hub(info) if info.admin_id.is_some() && info.admin_id == admin_id => Some((peer.id.clone(), info.codename.clone())),
            _ => None,
        })
        .collect()
}

/// Starts a change from `now` to `next` on the mesh band `band`. `quick` asks for the shortest
/// safe lead.
pub(super) async fn start(app: &App, band: &'static Band, now: BandConfig, next: BandConfig, quick: bool) -> ApiResult<Value> {
    let busy_error = || ApiError::conflict("A change of the mesh band is already in progress; wait until it ends.");
    if busy() {
        return Err(busy_error());
    }
    let mask = radio_switch::mask(&now, &next);
    if mask == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "nothing_to_change", "The mesh band already runs these settings."));
    }
    let targets = app.links.get().map(|links| links.established()).unwrap_or_default();
    let peers = app.mesh.as_ref().map(|mesh| mesh.peers()).unwrap_or_default();
    if targets.is_empty() {
        let on_air = app.mesh.as_ref().map_or(0, |mesh| peers.iter().filter(|peer| mesh.is_online(peer)).count());
        let message = if on_air > 0 {
            format!("{on_air} node(s) are on the air, but none has a secure link to this device yet. Links come up a few minutes after a node starts; try again then.")
        } else {
            "No node has a secure link to this device, so the change would reach nobody.".to_owned()
        };
        return Err(ApiError::new(StatusCode::CONFLICT, "no_links", message));
    }
    let mut codenames = HashMap::new();
    let mut targets_older = Vec::new();
    for peer in &targets {
        let info = peers.iter().find(|known| &known.id == peer).and_then(|known| match &known.announced {
            Announced::Hub(info) => Some(info.clone()),
            Announced::Unknown => None,
        });
        if let Some(info) = &info {
            codenames.insert(peer.clone(), info.codename.clone());
        }
        // Its version comes with its announce; until one is heard, take it for a current hub.
        targets_older.push((peer.clone(), info.as_ref().is_some_and(|info| older(&info.version))));
    }
    let unreached = app.mesh.as_ref().map(|mesh| unreached(peers.iter().filter(|peer| mesh.is_online(peer)), &targets, mesh.info().admin_id)).unwrap_or_default();
    let rtts = round_trips(app).await;
    let max_rtt = targets.iter().filter_map(|peer| rtts.get(peer)).max().copied().unwrap_or(Duration::from_secs(1));
    let legacy = radio_switch::is_hard(mask) && targets_older.iter().any(|(_, older)| *older);
    let plan = radio_switch::plan(targets.len(), max_rtt, now.modulation, next.modulation, quick, legacy).map_err(|error| match error {
        PlanError::TooMany => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "too_many_nodes", "Too many nodes for this band's speed to reach them all in time. Use a faster modulation first."),
        PlanError::TooManyForOlderHubs => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "too_many_nodes",
            "Nodes on older hubs follow a change within a minute, which is too short for this many nodes at this band's speed. Update them first.",
        ),
    })?;
    let id = u32::from_be_bytes(crate::random::bytes::<4>()?).max(1);
    let started = Instant::now();
    let change = Change::new(id, now, next, targets_older, plan, started);
    let nodes = change.targets.len();
    let estimate = plan.prepare + plan.go;
    {
        // Another request may have started one meanwhile.
        let mut run = RUN.lock().expect("radio change lock");
        if run.as_ref().is_some_and(|run| !run.change.is_done()) {
            return Err(busy_error());
        }
        *run = Some(Run { band, change, rx_at_switch: None, finished: None, codenames, unreached: unreached.clone() });
    }
    log::info!("radio: change {id:08x} of the mesh band to {} node(s) (mask {mask:#04x}); switch in about {} s", nodes, estimate.as_secs());
    audit(app, "radio.switch", format!("{} on {nodes} node(s), change {id:08x}", band.interface)).await;
    if !unreached.is_empty() {
        let names: Vec<&str> = unreached.iter().map(|(_, codename)| codename.as_str()).collect();
        log::warn!("radio: change {id:08x} does not reach {}: no secure link", names.join(", "));
        audit(app, "radio.switch", format!("change {id:08x} does not reach {}: no secure link", names.join(", "))).await;
    }
    tick(app).await;
    Ok(json!({
        "change_id": format!("{id:08x}"),
        "nodes": nodes,
        "unreached": unreached_view(&unreached),
        "stage": "preparing",
        "switch_in_ms": estimate.as_millis() as u64,
        "switch_at_ts_ms": crate::clock::now_ms() + estimate.as_millis() as i64,
    }))
}

/// Calls off the change running on this admin on `band`.
pub(super) fn cancel(band: &'static Band) -> bool {
    match RUN.lock().expect("radio change lock").as_mut() {
        Some(run) if !run.change.is_done() && std::ptr::eq(run.band, band) => {
            run.change.cancel();
            true
        }
        _ => false,
    }
}

/// Runs both sides; called every [`radio_switch::TICK`].
pub(super) async fn tick(app: &App) {
    let _one = TICKING.lock().await;
    tick_admin(app).await;
    watch_admin(app).await;
    let heard = {
        let seen = ADMIN_SEEN.lock().expect("admin seen lock");
        seen.heard.filter(|_| seen.link_up)
    };
    let actions = {
        let mut follower = FOLLOWER.lock().expect("radio follower lock");
        follower.as_mut().map(|(follower, band)| (follower.tick(Instant::now(), heard), *band))
    };
    if let Some((actions, band)) = actions {
        run_node_actions(app, band, None, actions).await;
    }
}

async fn tick_admin(app: &App) {
    let active = RUN.lock().expect("radio change lock").as_ref().is_some_and(|run| !run.change.is_done());
    if !active {
        let mut run = RUN.lock().expect("radio change lock");
        if run.as_ref().and_then(|run| run.finished).is_some_and(|(at, _)| at.elapsed() >= KEEP_RESULT) {
            *run = None;
        }
        return;
    }
    let rtts = round_trips(app).await;
    let rx = radio_bands::rx_packets(app);
    let (actions, band, previous, next, finished) = {
        let mut guard = RUN.lock().expect("radio change lock");
        let Some(run) = guard.as_mut() else { return };
        let heard = run.rx_at_switch.is_some_and(|at| rx > at);
        let actions = run.change.tick(Instant::now(), |peer| rtts.get(peer).copied().unwrap_or(Duration::from_secs(1)), heard);
        // Marked in the step that ends it, so the view always shows a pending or a finished change.
        let finished = if run.change.is_done() && run.finished.is_none() {
            run.finished = Some((Instant::now(), crate::clock::now_ms()));
            Some((summary(&run.change), outcome_per_node(&run.change)))
        } else {
            None
        };
        (actions, run.band, run.change.previous, run.change.next, finished)
    };
    for action in actions {
        match action {
            Action::Send(peer, message) => {
                send(app, &peer, message.encode()).await;
            }
            Action::SendLegacy(peer, secs) => {
                send(app, &peer, radio_config::encode_switch(secs, &next)).await;
            }
            Action::Switch => {
                log::info!("radio: switching the mesh band now");
                if let Err(error) = radio_bands::apply_with(app, band, next, None, false).await {
                    log::warn!("radio: switching failed: {}; calling the change off", error.message);
                    if let Some(run) = RUN.lock().expect("radio change lock").as_mut() {
                        run.change.cancel();
                    }
                }
                let rx = radio_bands::rx_packets(app);
                if let Some(run) = RUN.lock().expect("radio change lock").as_mut() {
                    run.rx_at_switch = Some(rx);
                }
            }
            Action::Keep => {
                if let Err(error) = radio_bands::save(app, band, &next).await {
                    log::warn!("radio: saving the new mesh band failed: {}", error.message);
                }
            }
            Action::Revert => {
                if let Err(error) = radio_bands::apply_with(app, band, previous, None, true).await {
                    log::warn!("radio: going back failed: {}", error.message);
                }
            }
        }
    }
    if let Some((summary, known)) = finished {
        log::info!("radio: {summary}");
        audit(app, "radio.switch", summary).await;
        remember(app, known).await;
    }
}

fn summary(change: &Change) -> String {
    let outcome = match change.stage {
        Stage::Done(Outcome::Kept) => "kept",
        Stage::Done(Outcome::Reverted) if change.asked => "called off after the switch: every node goes back",
        Stage::Done(Outcome::Reverted) => "reverted: too few nodes answered reliably on the new settings",
        Stage::Done(Outcome::Cancelled(CancelReason::Refused)) => "cancelled: a node cannot take it",
        Stage::Done(Outcome::Cancelled(CancelReason::NoAnswer)) if change.accepted().is_empty() => "cancelled: no node answered",
        Stage::Done(Outcome::Cancelled(CancelReason::NoAnswer)) => "cancelled: not every node answered",
        Stage::Done(Outcome::Cancelled(CancelReason::NotReady)) => "cancelled: a node accepted it but did not confirm the time to switch",
        Stage::Done(Outcome::Cancelled(CancelReason::Asked)) => "cancelled",
        _ => "in progress",
    };
    let silent = match change.unanswered().len() {
        0 => String::new(),
        silent => format!(", {silent} did not answer the call to go back"),
    };
    format!(
        "change {:08x} {outcome}; {} confirmed, {} refused, {} missing, {} on older hubs{silent}",
        change.id,
        change.confirmed().len(),
        change.refused().len(),
        change.missing().len(),
        change.legacy().len()
    )
}

/// Handles a frame of the protocol; false if it is not one (it may be `KRC1`).
pub(super) async fn on_frame(app: &App, peer: &str, payload: &[u8]) -> bool {
    let Some(message) = Message::decode(payload) else { return false };
    if let Message::Ack { id, phase, status, tx_power } = message {
        if let Some(run) = RUN.lock().expect("radio change lock").as_mut() {
            run.change.ack(peer, id, phase, status, tx_power);
        }
        return true;
    }
    // Only our admin may change the radio of this node.
    if crate::api::our_admin(app).await.ok().flatten().as_deref() != Some(peer) {
        static NOTED: crate::clock::Every = crate::clock::Every::secs(crate::clock::LOG_EVERY);
        if NOTED.due() {
            log::warn!("radio: ignored a radio change from {peer}, which is not our admin");
        }
        return true;
    }
    let Some(band) = radio_bands::mesh_band(app) else { return true };
    let current = radio_bands::current(app, band).await;
    let limits = radio_bands::band_limits(app, band).await;
    let ranges = radio_bands::ranges(band);
    let check = |config: &BandConfig| {
        let config = config.capped(&limits);
        (config.validate(ranges, &limits).is_empty() && config.modulation != Modulation::Off).then_some(config)
    };
    let actions = {
        let mut follower = FOLLOWER.lock().expect("radio follower lock");
        let (follower, _) = follower.get_or_insert_with(|| (Follower::default(), band));
        follower.on_message(Instant::now(), message, current, check)
    };
    run_node_actions(app, band, Some(peer), actions).await;
    true
}

async fn run_node_actions(app: &App, band: &'static Band, admin: Option<&str>, actions: Vec<NodeAction>) {
    for action in actions {
        match action {
            NodeAction::Reply(message) => {
                if let Some(admin) = admin {
                    send(app, admin, message.encode()).await;
                }
            }
            NodeAction::Switch(config) => {
                log::info!("radio: the admin's change: switching the mesh band now");
                // Supersedes the watch on a change made on this node alone.
                radio_bands::clear_pending();
                if let Err(error) = radio_bands::apply_with(app, band, config, None, false).await {
                    log::warn!("radio: switching failed: {}; going back", error.message);
                    if let Some((follower, _)) = FOLLOWER.lock().expect("radio follower lock").as_mut() {
                        follower.switch_failed(Instant::now());
                    }
                }
            }
            NodeAction::Keep(config) => {
                log::info!("radio: the admin confirmed the new mesh band (or is heard on it), keeping it");
                if let Err(error) = radio_bands::save(app, band, &config).await {
                    log::warn!("radio: saving the new mesh band failed: {}", error.message);
                }
            }
            NodeAction::Revert(config) => {
                log::warn!("radio: no confirmation from the admin on the new mesh band, going back");
                if let Err(error) = radio_bands::apply_with(app, band, config, None, true).await {
                    log::warn!("radio: going back failed: {}", error.message);
                }
            }
        }
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Preparing => "preparing",
        Stage::Scheduled => "scheduled",
        Stage::Checking | Stage::Confirming => "confirming",
        Stage::Done(Outcome::Kept) => "kept",
        Stage::Done(Outcome::Reverted) => "reverted",
        Stage::Done(Outcome::Cancelled(_)) => "cancelled",
        Stage::Cancelling { .. } => "cancelling",
    }
}

fn unreached_view(unreached: &[(String, String)]) -> Vec<Value> {
    unreached.iter().map(|(id, codename)| json!({ "id": id, "codename": codename })).collect()
}

fn nodes_view(run: &Run) -> Value {
    let change = &run.change;
    let named = |ids: Vec<&str>| ids.into_iter().map(|id| json!({ "id": id, "codename": run.codenames.get(id) })).collect::<Vec<_>>();
    json!({
        "targets": change.targets.len(),
        "accepted": named(change.accepted()),
        "refused": named(change.refused()),
        "missing": named(change.missing()),
        "confirmed": named(change.confirmed()),
        "older_hubs": named(change.legacy()),
        "unreached": unreached_view(&run.unreached),
    })
}

/// The change under way on `band`, as `pending_switch`; on the admin with every node's answer.
pub(super) fn view(band: &'static Band) -> Option<Value> {
    let now = Instant::now();
    if let Some(run) = RUN.lock().expect("radio change lock").as_ref().filter(|run| std::ptr::eq(run.band, band) && !run.change.is_done()) {
        let switch_in = run.change.switch_at.map(|at| at.saturating_duration_since(now)).or_else(|| (run.change.stage == Stage::Preparing).then(|| run.change.started + run.change.plan.prepare + run.change.plan.go - now));
        return Some(json!({
            "change_id": format!("{:08x}", run.change.id),
            "stage": stage_name(run.change.stage),
            "switched": matches!(run.change.stage, Stage::Checking | Stage::Confirming | Stage::Cancelling { revert: true, .. }),
            "switch_in_ms": (!matches!(run.change.stage, Stage::Checking | Stage::Confirming)).then(|| switch_in.map(|left| left.as_millis() as u64)).flatten(),
            "at_ts_ms": crate::clock::now_ms() + switch_in.map_or(0, |left| left.as_millis() as i64),
            "config": radio_bands::config_view(&run.change.next),
            "nodes": nodes_view(run),
        }));
    }
    let follower = FOLLOWER.lock().expect("radio follower lock");
    let (follower, followed) = follower.as_ref()?;
    if !std::ptr::eq(*followed, band) {
        return None;
    }
    let (id, next, switched) = follower.current()?;
    let switch_in = follower.switch_in(now);
    Some(json!({
        "change_id": format!("{id:08x}"),
        "stage": if switched { "confirming" } else if switch_in.is_some() { "scheduled" } else { "preparing" },
        "switched": switched,
        "switch_in_ms": switch_in.map(|left| left.as_millis() as u64),
        "at_ts_ms": crate::clock::now_ms() + switch_in.map_or(0, |left| left.as_millis() as i64),
        "config": radio_bands::config_view(&next),
    }))
}

/// This admin's last finished change on `band`, for ten minutes after it ended.
pub(super) fn last(band: &'static Band) -> Option<Value> {
    let run = RUN.lock().expect("radio change lock");
    let run = run.as_ref().filter(|run| std::ptr::eq(run.band, band))?;
    let (_, ended_ts_ms) = run.finished?;
    Some(json!({
        "change_id": format!("{:08x}", run.change.id),
        "outcome": stage_name(run.change.stage),
        "summary": summary(&run.change),
        "ended_ts_ms": ended_ts_ms,
        "config": radio_bands::config_view(&run.change.next),
        "nodes": nodes_view(run),
    }))
}

#[cfg(test)]
mod tests {
    use super::{older, unreached};
    use kaonic_mesh::announce::{Announced, NodeInfo};
    use kaonic_mesh::node::Peer;

    #[test]
    fn a_change_names_our_nodes_without_a_link() {
        let peer = |id: &str, admin_id| Peer {
            id: id.into(),
            destination: String::new(),
            announced: Announced::Hub(NodeInfo { codename: format!("node-{id}"), version: "0.4.2".into(), is_admin: false, admin_id }),
            hops: 1,
            via: None,
            rssi: None,
            first_seen: 0,
            last_seen: 0,
        };
        let peers = [peer("linked", Some([1; 16])), peer("unlinked", Some([1; 16])), peer("foreign", Some([2; 16])), peer("waiting", None)];
        let found = unreached(peers.iter(), &["linked".to_owned()], Some([1; 16]));
        assert_eq!(found, [("unlinked".to_owned(), "node-unlinked".to_owned())]);
        assert!(unreached(peers.iter(), &[], None).is_empty(), "without an admin no node is ours");
    }

    #[test]
    fn hubs_up_to_0_3_2_may_not_know_the_protocol() {
        assert!(older("0.3.0"));
        assert!(older("0.3.2"));
        assert!(older(""));
        assert!(older("garbage"));
        assert!(!older("0.3.3"));
        assert!(!older("0.4.0-rc1"));
        assert!(!older("1.0.0"));
    }
}
