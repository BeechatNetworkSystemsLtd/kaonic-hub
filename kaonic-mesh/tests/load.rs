//! A channel filled with bulk data, on the emulated radio: voice gets through and links stay up.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kaonic_handshake::Credentials;
use kaonic_mesh::announce::NodeInfo;
use kaonic_mesh::group::{GroupChannel, GroupKeyMaterial};
use kaonic_mesh::links::{Auth, Links};
use kaonic_mesh::{Mesh, MeshConfig};
use kaonic_pki::{CertRequest, Certificate, Identity};
use kaonic_sim_air::{Air, MediumConfig};
use kaonic_trust::{Allowlist, Trust};
use reticulum::identity::PrivateIdentity;
use x25519_dalek::{PublicKey, StaticSecret};

/// Links count as settled when none changed for this long.
const SETTLED: Duration = Duration::from_secs(8);

/// `KAONIC_TEST_LOG=info` shows what the links do.
struct Logger(log::LevelFilter);

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= self.0 && metadata.target().starts_with("kaonic_mesh::links")
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{:?} {}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default(), record.args());
        }
    }

    fn flush(&self) {}
}

fn init_log() {
    if let Some(filter) = std::env::var("KAONIC_TEST_LOG").ok().and_then(|text| text.parse().ok()) {
        let _ = log::set_logger(Box::leak(Box::new(Logger(filter))));
        log::set_max_level(filter);
    }
}

const ISSUED_AT: u64 = 1_792_000_000;
/// A voice packet: 4 Opus frames of 20 ms.
const VOICE_EVERY: Duration = Duration::from_millis(80);
const VOICE_BYTES: usize = 220;
const VOICE_PACKETS: usize = 150;
/// The most voice a listener may lose while another node floods the channel, in percent.
const LOSS_MAX: f64 = 3.0;

struct Keys {
    x25519: StaticSecret,
    ed25519: SigningKey,
}

impl Keys {
    fn new(seed: u8) -> Self {
        Self { x25519: StaticSecret::from([seed.wrapping_add(100); 32]), ed25519: SigningKey::from_bytes(&[seed; 32]) }
    }

    fn identity(&self) -> Identity {
        Identity { x25519: PublicKey::from(&self.x25519).to_bytes(), ed25519: self.ed25519.verifying_key().to_bytes() }
    }

    fn id(&self) -> String {
        self.identity().hash().to_hex()
    }
}

/// A node of the network `all[0]` administers, with everyone in `all` allowed.
async fn node(air: &Air, name: &str, keys: &Keys, all: &[Keys]) -> (Arc<Mesh>, Arc<Links>) {
    let (admin, identity) = (&all[0], keys.identity());
    let root = Certificate::new_root(&admin.identity(), &admin.ed25519, ISSUED_AT).unwrap();
    let is_admin = identity == admin.identity();
    let cert = if is_admin {
        root.clone()
    } else {
        let request = CertRequest::create(&identity, &keys.ed25519, b"link").unwrap();
        root.issue(&admin.ed25519, &request, &identity, ISSUED_AT).unwrap()
    };
    let allowlist = Allowlist::sign(&admin.ed25519, 1, all.iter().map(|keys| keys.identity().hash())).unwrap();
    let trust = Trust::from_der(root.der(), cert.der(), allowlist.as_bytes()).unwrap();
    let auth = Auth { credentials: Credentials { identity, key: keys.ed25519.clone(), cert }, trust };
    let info = NodeInfo { codename: name.to_owned(), version: "test".into(), is_admin, admin_id: Some(admin.identity().hash().0) };
    let config = MeshConfig { radio: format!("air://{}/{name}", air.local_addr()), announce_secs: 5, offline_secs: 60, settings: None, ..MeshConfig::default() };
    let mesh = Mesh::start(PrivateIdentity::new(keys.x25519.clone(), keys.ed25519.clone()), info, config).await.expect("mesh starts");
    let links = Links::start(mesh.clone(), Some(auth), Box::new(|_| {})).await;
    (mesh, links)
}

/// The reference mode: 800 kbit/s, and a small gap between frames.
fn channel() -> MediumConfig {
    MediumConfig { bit_rate: 800_000, tx_gap_us: 1000, ..MediumConfig::default() }
}

/// `flooder` sends bulk to `sink` as fast as it can while `talker` talks: both hear the voice,
/// some bulk still gets through, and it flows again once the talker stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voice_survives_another_nodes_bulk_data() {
    let air = Air::start("127.0.0.1:0".parse().unwrap(), channel(), 5).await.unwrap();
    let all = [Keys::new(1), Keys::new(2), Keys::new(3)];
    let (flooder, flooder_links) = node(&air, "flooder", &all[0], &all).await;
    let (sink, sink_links) = node(&air, "sink", &all[1], &all).await;
    let (talker, _talker_links) = node(&air, "talker", &all[2], &all).await;
    let sink_id = all[1].id();
    for _ in 0..600 {
        if flooder_links.established().contains(&sink_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(flooder_links.established().contains(&sink_id), "the bulk link is up");
    let link = flooder_links.link_of(&sink_id);

    let key = GroupKeyMaterial::generate(1);
    let voice = GroupChannel::open(&talker, "ptt.all", key.clone()).await.unwrap();
    let at_flooder = GroupChannel::open(&flooder, "ptt.all", key.clone()).await.unwrap();
    let at_sink = GroupChannel::open(&sink, "ptt.all", key).await.unwrap();
    let (mut flooder_hears, mut sink_hears) = (at_flooder.subscribe(), at_sink.subscribe());

    let listening = [(flooder.clone(), at_flooder.subscribe()), (sink.clone(), at_sink.subscribe())].map(|(mesh, mut hears)| {
        tokio::spawn(async move {
            while hears.recv().await.is_ok() {
                mesh.note_voice();
            }
        })
    });

    let bulk = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut arrivals = sink_links.subscribe();
    let counted = bulk.clone();
    let counting = tokio::spawn(async move {
        loop {
            match arrivals.recv().await {
                Ok(_) => _ = counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
    });
    let sender = flooder_links.clone();
    let flood = tokio::spawn(async move {
        let mut packet = vec![kaonic_mux::MUX, 0x10, 0x00, 1];
        packet.resize(1200, 7);
        loop {
            sender.send(&sink_id, &packet).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let count = || bulk.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = count();

    let mut tick = tokio::time::interval(VOICE_EVERY);
    for _ in 0..VOICE_PACKETS {
        tick.tick().await;
        // As push-to-talk does for what it sends and hears.
        talker.note_voice();
        voice.send(&[5; VOICE_BYTES]).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let during = count() - before;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = count() - before - during;
    flood.abort();
    counting.abort();
    listening.iter().for_each(|task| task.abort());

    let lost = |receiver: &mut tokio::sync::broadcast::Receiver<_>| {
        let heard = std::iter::from_fn(|| receiver.try_recv().ok()).count();
        100.0 * (VOICE_PACKETS - heard.min(VOICE_PACKETS)) as f64 / VOICE_PACKETS as f64
    };
    let (flooder_lost, sink_lost) = (lost(&mut flooder_hears), lost(&mut sink_hears));
    println!("voice lost: {flooder_lost:.1} % at the flooder, {sink_lost:.1} % at the sink; bulk packets: {before} before, {during} during, {after} after");
    println!("air: {:?}", air.stats());
    assert!(before > 0 && during > 0, "bulk flows, also while someone talks");
    assert!(after * 2 > before, "bulk is back after the talk");
    assert_eq!(flooder_links.link_of(&all[1].id()), link, "the link stays up");
    assert!(flooder_lost <= LOSS_MAX && sink_lost <= LOSS_MAX, "voice lost: {flooder_lost:.1} % and {sink_lost:.1} %");
}

/// How long the overload lasts: several times what an unheard link lives.
const OVERLOAD: Duration = Duration::from_secs(75);

/// Two pairs of nodes flood each other: the links between all four stay up, also those that carry
/// nothing but keepalives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_survive_an_overloaded_channel() {
    init_log();
    for seed in seeds() {
        let air = Air::start("127.0.0.1:0".parse().unwrap(), channel(), seed).await.unwrap();
        let all = [Keys::new(1), Keys::new(2), Keys::new(3), Keys::new(4)];
        let mut nodes = Vec::new();
        for (keys, name) in all.iter().zip(["a", "b", "c", "d"]) {
            nodes.push(node(&air, name, keys, &all).await);
        }
        let links: Vec<Arc<Links>> = nodes.iter().map(|(_, links)| links.clone()).collect();
        let full = |links: &[Arc<Links>]| links.iter().all(|links| links.established().len() == all.len() - 1);
        for _ in 0..1200 {
            if full(&links) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(full(&links), "every pair is linked");
        let ids = |links: &[Arc<Links>]| -> Vec<_> { links.iter().map(|links| all.iter().map(|keys| links.link_of(&keys.id())).collect::<Vec<_>>()).collect() };
        // Two ends that opened a link at once still settle on one of them: not a loss.
        let (mut last, mut since) = (ids(&links), std::time::Instant::now());
        while since.elapsed() < SETTLED {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = ids(&links);
            if now != last || !full(&links) {
                (last, since) = (now, std::time::Instant::now());
            }
        }

        // Each request is answered with as much, like a flood of large pings.
        let mut tasks = Vec::new();
        for (from, to) in [(1, 3), (3, 1), (2, 0), (0, 2)] {
            let (sender, peer) = (links[from].clone(), all[to].id());
            tasks.push(tokio::spawn(async move {
                let mut packet = vec![kaonic_mux::MUX, 0x10, 0x00, 1];
                packet.resize(1200, 7);
                loop {
                    sender.send(&peer, &packet).await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }));
        }
        let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for links in &links {
            let (mut arrivals, delivered) = (links.subscribe(), delivered.clone());
            tasks.push(tokio::spawn(async move {
                while arrivals.recv().await.is_ok() {
                    delivered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }));
        }
        let (mut drops, mut worst) = (0, 0);
        let end = std::time::Instant::now() + OVERLOAD;
        while std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let now = ids(&links);
            let gone = last.iter().flatten().zip(now.iter().flatten()).filter(|(before, now)| before.is_some() && before != now).count();
            drops += gone;
            worst = worst.max(now.iter().flatten().filter(|id| id.is_none()).count() - all.len());
            last = now;
        }
        for task in tasks {
            task.abort();
        }
        println!("seed {seed}: {drops} link ends lost, at most {worst} of 12 down at once, {} bulk packets delivered; air: {:?}", delivered.load(std::sync::atomic::Ordering::Relaxed), air.stats());
        assert_eq!(drops, 0, "links dropped in the overload (seed {seed})");
    }
}

/// `KAONIC_TEST_SEEDS=1,2,3` repeats the overload on other random channels.
fn seeds() -> Vec<u64> {
    std::env::var("KAONIC_TEST_SEEDS").ok().map(|text| text.split(',').filter_map(|seed| seed.parse().ok()).collect()).unwrap_or_else(|| vec![5])
}

/// What goes on beside a flow.
#[derive(Clone, Copy, PartialEq)]
enum Beside {
    Nothing,
    /// Two others exchange three short messages a second each way.
    Messages,
    /// Another node sends five large packets a second: about an eighth of the channel.
    LightFlow,
    /// Someone without our key sends GROUP packets, which look like voice from outside.
    StrangersGroup,
}

/// How many packets a flow between two nodes delivers in 15 s.
async fn flow_beside(beside: Beside, seed: u64) -> usize {
    let air = Air::start("127.0.0.1:0".parse().unwrap(), channel(), seed).await.unwrap();
    let all = [Keys::new(1), Keys::new(2), Keys::new(3), Keys::new(4)];
    let mut nodes = Vec::new();
    for (keys, name) in all.iter().zip(["a", "b", "c", "d"]) {
        nodes.push(node(&air, name, keys, &all).await);
    }
    let links: Vec<Arc<Links>> = nodes.iter().map(|(_, links)| links.clone()).collect();
    for _ in 0..1200 {
        if links.iter().all(|links| links.established().len() == all.len() - 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(SETTLED).await;

    let mut tasks = Vec::new();
    let mut send = |from: usize, to: usize, size: usize, every: Duration| {
        let (sender, peer) = (links[from].clone(), all[to].id());
        tasks.push(tokio::spawn(async move {
            let mut packet = vec![kaonic_mux::MUX, 0x10, 0x00, 1];
            packet.resize(size, 7);
            loop {
                sender.send(&peer, &packet).await;
                tokio::time::sleep(every).await;
            }
        }));
    };
    send(1, 3, 1200, Duration::from_millis(10));
    match beside {
        Beside::Nothing => {}
        Beside::Messages => {
            send(0, 2, 120, Duration::from_millis(333));
            send(2, 0, 120, Duration::from_millis(333));
        }
        Beside::LightFlow => send(0, 2, 1000, Duration::from_millis(200)),
        Beside::StrangersGroup => {
            let group = GroupChannel::open(&nodes[0].0, "stranger", GroupKeyMaterial::generate(1)).await.unwrap();
            tasks.push(tokio::spawn(async move {
                loop {
                    group.send(&[0]).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }));
        }
    }
    let (mut arrivals, end) = (links[3].subscribe(), tokio::time::Instant::now() + Duration::from_secs(15));
    let mut delivered = 0;
    while let Ok(received) = tokio::time::timeout_at(end, arrivals.recv()).await {
        delivered += usize::from(received.is_ok_and(|message| message.packet.len() == 1200));
    }
    tasks.iter().for_each(|task| task.abort());
    delivered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn little_traffic_of_others_does_not_slow_a_flow_much() {
    let (alone, messages, light, group) =
        tokio::join!(flow_beside(Beside::Nothing, 21), flow_beside(Beside::Messages, 21), flow_beside(Beside::LightFlow, 21), flow_beside(Beside::StrangersGroup, 21));
    println!("delivered {alone} packets alone, {messages} beside short messages, {light} beside a light flow, {group} beside a stranger's GROUP packets");
    // Now and then a link goes through a node that both ends hear, which takes a quarter.
    for (beside, least) in [(messages, 65), (light, 55), (group, 65)] {
        assert!(beside * 100 >= alone * least, "{beside} packets beside others, {alone} alone");
    }
}
