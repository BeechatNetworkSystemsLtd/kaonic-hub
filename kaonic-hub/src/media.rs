//! Media streams. A source (a camera or a video file encoded by a GStreamer child, or a stream
//! heard on a UDP port) is relayed as it is to other nodes over the mesh VPN, to hosts on a
//! local network, and to browsers for preview. Nothing is decoded or re-encoded on the way:
//! browsers decode the preview themselves.
//!
//! H.264, H.265 and files travel as MPEG-TS over UDP; MJPEG as RTP/JPEG (RFC 2435).

pub mod inspect;
pub mod log;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc};

use self::inspect::{Inspector, frames_in};
use self::log::{EventLog, Level, Origin, parse_gstreamer};

const TS_PACKET: usize = 188;
const FILE_EXTENSIONS: [&str; 4] = ["ts", "mp4", "mov", "mkv"];
/// Rate the stream to another node is paced at, so bursts do not overflow the radio's queue.
pub const DEFAULT_PACE_KBPS: u32 = 1200;
/// Datagrams older than this in a paced queue are dropped rather than sent late.
const MAX_LAG: Duration = Duration::from_millis(500);
/// Datagrams a paced output holds; more are dropped.
const PACE_QUEUE: usize = 256;
/// Larger datagrams are not a stream this node relays.
const MAX_DATAGRAM: usize = 2048;
/// RFC 2435 carries at most 2040 pixels per side.
const MAX_JPEG_SIDE: u32 = 2040;
/// Last lines of the GStreamer child's output kept for the error report.
const STDERR_LINES: usize = 6;
/// Wait before a failed GStreamer child is started again (a camera plugged back in resumes).
const RETRY_AFTER: Duration = Duration::from_secs(3);
/// A repeated file that ends this fast this many times in a row is not played again.
const INSTANT_RUN: Duration = Duration::from_secs(2);
const INSTANT_RUNS: u32 = 5;
/// A stream without data for this long is reported as silent.
const SILENT_AFTER: Duration = Duration::from_secs(3);
/// How long the first data may take before the wait is reported.
const FIRST_DATA: Duration = Duration::from_secs(10);
/// Rates are measured over this many seconds; losses are summed up over the longer time.
const RATE_SECONDS: usize = 5;
const LOSS_SECONDS: u32 = 15;
/// Different senders, and different reasons to reject data, remembered in one session.
const MAX_NOTED: usize = 16;
/// Errors and warnings are logged. The buffer pool warns at every frame of a loopback camera
/// although nothing is wrong.
const GST_DEBUG: &str = "2,v4l2bufferpool:1";
/// How long capabilities are reused, and how long one probe command may take.
const CAPABILITIES_FOR: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// GStreamer's first run on a system scans every plugin, which takes this CPU many seconds. The
/// result is only kept when the scan finishes, so it is given the time.
const SCAN_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a request waits for that scan before it answers that the check is still running.
const SCAN_WAIT: Duration = Duration::from_secs(3);

/// Where video files to stream are kept. A folder whose path has characters outside
/// `[A-Za-z0-9._/-]` is not used.
pub fn media_dir() -> Option<PathBuf> {
    let dir = std::env::var("KAONIC_MEDIA_DIR").unwrap_or_else(|_| "/usr/local/media".into());
    dir.chars().all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c)).then(|| PathBuf::from(dir))
}

/// A file name that is safe as a GStreamer argument: `[A-Za-z0-9._-]`, not starting with `.` or `-`.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.starts_with(['.', '-']) && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/* ── capabilities ── */

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CameraSize {
    pub width: u32,
    pub height: u32,
    pub fps: Vec<f32>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CameraFormat {
    /// `mjpeg`, `yuyv`, `h264` or `h265`.
    pub format: String,
    pub sizes: Vec<CameraSize>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Camera {
    pub device: String,
    pub name: String,
    pub formats: Vec<CameraFormat>,
}

impl Camera {
    /// Whether the camera captures `format` at this size and frame rate.
    pub fn offers(&self, format: &str, width: u32, height: u32, fps: u32) -> bool {
        self.formats.iter().any(|f| f.format == format && f.sizes.iter().any(|s| s.width == width && s.height == height && s.fps.iter().any(|v| (*v - fps as f32).abs() < 0.01)))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MediaFile {
    pub name: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Capabilities {
    pub cameras: Vec<Camera>,
    /// Software H.264 (x264) and camera H.264 (UVC) encoding available to GStreamer.
    pub cpu_h264: bool,
    pub camera_h264: bool,
    /// GStreamer can carry H.265 from a camera that encodes it.
    pub camera_h265: bool,
    pub gstreamer: bool,
    /// GStreamer is still being checked, so the encoders above are not known yet.
    pub gstreamer_checking: bool,
    pub files: Vec<MediaFile>,
    /// The folder files are read from, if usable.
    pub media_dir: Option<String>,
    /// The mesh VPN's MTU, which sizes the datagrams sent to other nodes.
    pub mtu: u32,
}

/// Parses `v4l2-ctl --list-formats-ext`.
pub fn parse_formats(text: &str) -> Vec<CameraFormat> {
    let mut formats: Vec<CameraFormat> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            let format = match line.split('\'').nth(1).unwrap_or_default() {
                "MJPG" => "mjpeg",
                "YUYV" => "yuyv",
                "H264" => "h264",
                "HEVC" => "h265",
                _ => "",
            };
            formats.push(CameraFormat { format: format.to_owned(), sizes: Vec::new() });
        } else if let Some(size) = line.strip_prefix("Size: Discrete ") {
            let Some((width, height)) = size.split_once('x') else { continue };
            let (Ok(width), Ok(height)) = (width.trim().parse(), height.trim().parse()) else { continue };
            if let Some(format) = formats.last_mut() {
                format.sizes.push(CameraSize { width, height, fps: Vec::new() });
            }
        } else if line.starts_with("Interval:") {
            let fps = line.split('(').nth(1).and_then(|rest| rest.split(' ').next()).and_then(|value| value.parse::<f32>().ok());
            if let (Some(fps), Some(size)) = (fps, formats.last_mut().and_then(|format| format.sizes.last_mut())) {
                size.fps.push(fps);
            }
        }
    }
    formats.retain(|format| !format.format.is_empty() && !format.sizes.is_empty());
    formats
}

#[derive(Debug, PartialEq)]
enum Probe {
    Output(String),
    /// It ran and said no.
    Failed,
    /// It could not run, or was killed: this says nothing about what was asked.
    Broken,
    TimedOut,
}

/// Runs a probe at low priority, killed if it takes longer than `limit`.
async fn probe(program: &str, args: &[&str], limit: Duration) -> Probe {
    let child = tokio::process::Command::new("nice").args(["-n", "10", program]).args(args).stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).output();
    match tokio::time::timeout(limit, child).await {
        Err(_) => Probe::TimedOut,
        Ok(Ok(output)) if output.status.success() => Probe::Output(String::from_utf8_lossy(&output.stdout).into_owned()),
        Ok(Ok(output)) if output.status.code().is_some() => Probe::Failed,
        Ok(_) => Probe::Broken,
    }
}

async fn run(program: &str, args: &[&str]) -> Option<String> {
    match probe(program, args, PROBE_TIMEOUT).await {
        Probe::Output(text) => Some(text),
        Probe::Failed | Probe::Broken | Probe::TimedOut => None,
    }
}

/// The GStreamer elements streams are made with.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Elements {
    gstreamer: bool,
    x264: bool,
    uvc_h264: bool,
    h265: bool,
}

/// Found once: elements only change with the system image.
static ELEMENTS: tokio::sync::Mutex<Option<Elements>> = tokio::sync::Mutex::const_new(None);

/// Whether GStreamer has `name`; `None` when the check did not finish. A check that broke counts
/// as "no" for now and clears `sure`.
async fn has_element(name: &str, sure: &mut bool) -> Option<bool> {
    match probe("gst-inspect-1.0", &["--exists", name], SCAN_TIMEOUT).await {
        Probe::Output(_) => Some(true),
        Probe::Failed => Some(false),
        Probe::Broken => {
            *sure = false;
            Some(false)
        }
        Probe::TimedOut => None,
    }
}

async fn find_elements() -> Option<Elements> {
    // Held during the scan, so there is one at a time and the others wait for its result.
    let mut known = ELEMENTS.lock().await;
    if known.is_some() {
        return *known;
    }
    let mut sure = true;
    if !has_element("udpsink", &mut sure).await? {
        return Some(Elements::default());
    }
    let found = Elements {
        gstreamer: true,
        x264: has_element("x264enc", &mut sure).await?,
        uvc_h264: has_element("uvch264src", &mut sure).await?,
        h265: has_element("h265parse", &mut sure).await?,
    };
    if sure {
        *known = Some(found);
    }
    Some(found)
}

/// The elements, or `None` while they are still being checked. The check runs on its own task,
/// so it goes on when the caller stops waiting.
async fn elements() -> Option<Elements> {
    tokio::time::timeout(SCAN_WAIT, tokio::spawn(find_elements())).await.ok()?.ok()?
}

/// Starts the GStreamer check, so it is usually done before anyone asks.
pub fn warm_up() {
    tokio::spawn(find_elements());
}

async fn cameras() -> Vec<Camera> {
    let mut devices: Vec<String> = std::fs::read_dir("/dev")
        .map(|dir| dir.filter_map(Result::ok).map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.len() > 5 && name.starts_with("video") && name[5..].chars().all(|c| c.is_ascii_digit())).collect())
        .unwrap_or_default();
    devices.sort_by_key(|name| name[5..].parse::<u32>().unwrap_or(u32::MAX));
    let mut cameras = Vec::new();
    for name in devices.into_iter().take(16) {
        let device = format!("/dev/{name}");
        let Some(listing) = run("v4l2-ctl", &["-d", &device, "--list-formats-ext"]).await else { continue };
        let formats = parse_formats(&listing);
        if formats.is_empty() {
            continue;
        }
        let info = run("v4l2-ctl", &["-d", &device, "--info"]).await.unwrap_or_default();
        let name = info.lines().find_map(|line| line.trim().strip_prefix("Card type").map(|rest| rest.trim_start_matches([' ', ':', '\t']).trim().to_owned())).unwrap_or_else(|| device.clone());
        cameras.push(Camera { device, name, formats });
    }
    cameras
}

pub fn files() -> Vec<MediaFile> {
    let Some(dir) = media_dir() else { return Vec::new() };
    let mut files: Vec<MediaFile> = std::fs::read_dir(dir)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()).is_some_and(|ext| FILE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())))
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    valid_file_name(&name).then_some(())?;
                    Some(MediaFile { name, bytes: entry.metadata().ok()?.len() })
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    files
}

pub fn vpn_mtu() -> u32 {
    std::fs::read_to_string("/sys/class/net/kaonic0/mtu").ok().and_then(|text| text.trim().parse().ok()).unwrap_or(786)
}

static CAPABILITIES: tokio::sync::Mutex<Option<(Instant, Capabilities)>> = tokio::sync::Mutex::const_new(None);

/// What this node can stream, probed at most every few seconds whoever asks.
pub async fn capabilities() -> Capabilities {
    let mut cached = CAPABILITIES.lock().await;
    if let Some((at, capabilities)) = cached.as_ref()
        && at.elapsed() < CAPABILITIES_FOR
    {
        return capabilities.clone();
    }
    let elements = elements().await;
    let found = elements.unwrap_or_default();
    let capabilities = Capabilities {
        cameras: cameras().await,
        cpu_h264: found.x264,
        camera_h264: found.uvc_h264,
        camera_h265: found.h265,
        gstreamer: found.gstreamer,
        gstreamer_checking: elements.is_none(),
        files: files(),
        media_dir: media_dir().map(|dir| dir.to_string_lossy().into_owned()),
        mtu: vpn_mtu(),
    };
    if !capabilities.gstreamer_checking {
        *cached = Some((Instant::now(), capabilities.clone()));
    }
    capabilities
}

/* ── what to stream ── */

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Codec {
    Mjpeg,
    H264,
    H265,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Encoder {
    /// The camera encodes (MJPEG, H.265, or H.264 on a UVC H.264 camera).
    Camera,
    /// x264 on this node's CPU.
    Cpu,
}

impl Source {
    fn describe(&self) -> String {
        match self {
            Source::Camera { device, width, height, fps, codec, encoder, .. } => {
                let codec = match codec {
                    Codec::Mjpeg => "MJPEG",
                    Codec::H264 => "H.264",
                    Codec::H265 => "H.265",
                };
                let by = if *encoder == Encoder::Cpu { ", encoded by this node" } else { "" };
                format!("{device}, {codec} {width}x{height} at {fps} fps{by}")
            }
            Source::File { name, repeat } => format!("the file {name}{}", if *repeat { ", repeated" } else { "" }),
            Source::Udp { port } => format!("streams arriving on UDP port {port}"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Source {
    Camera { device: String, width: u32, height: u32, fps: u32, codec: Codec, encoder: Encoder, bitrate_kbps: Option<u32> },
    File { name: String, #[serde(default)] repeat: bool },
    Udp { port: u16 },
}

/// Where a stream goes. A peer is addressed through its tunnel address on the mesh VPN.
#[derive(Clone, Debug, PartialEq)]
pub enum Output {
    Peer { peer_id: String, address: SocketAddr },
    Host { address: SocketAddr },
}

impl Output {
    fn describe(&self) -> String {
        match self {
            Output::Peer { peer_id, address } => format!("node {} ({address})", peer_id.chars().take(8).collect::<String>()),
            Output::Host { address } => address.to_string(),
        }
    }
}

/// How the stream is carried, as browsers need to know to decode it.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Mpegts,
    RtpJpeg,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Mpegts => "MPEG-TS",
            Format::RtpJpeg => "RTP/JPEG",
        }
    }
}

/// Recognises a stream from a datagram: MPEG-TS sync byte or an RTP/JPEG header.
pub fn sniff(datagram: &[u8]) -> Option<Format> {
    match datagram {
        [0x47, ..] if datagram.len() % TS_PACKET == 0 => Some(Format::Mpegts),
        [first, second, ..] if first >> 6 == 2 && second & 0x7f == 26 => Some(Format::RtpJpeg),
        _ => None,
    }
}

fn tokens(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// The GStreamer pipeline (gst-launch arguments) that encodes `source` into `port` on loopback.
/// Values come from numbers, fixed words and an enumerated device; the file path is one argument.
pub fn pipeline(source: &Source, camera: Option<&Camera>, file: Option<&Path>, port: u16, mtu: u32) -> Result<Vec<String>, String> {
    let sink = format!("udpsink host=127.0.0.1 port={port} sync=false async=false");
    let rtp_mtu = mtu.saturating_sub(28).max(400);
    match source {
        Source::Camera { width, height, fps, codec, encoder, bitrate_kbps, .. } => {
            let camera = camera.ok_or("There is no such camera.")?;
            let device = &camera.device;
            let kbps = bitrate_kbps.unwrap_or(700);
            let mut line = match (codec, encoder) {
                (Codec::Mjpeg, _) => {
                    if !camera.offers("mjpeg", *width, *height, *fps) {
                        return Err(format!("The camera has no MJPEG at {width}x{height} and {fps} fps."));
                    }
                    if *width > MAX_JPEG_SIDE || *height > MAX_JPEG_SIDE {
                        return Err(format!("MJPEG streams are at most {MAX_JPEG_SIDE} pixels per side."));
                    }
                    tokens(&format!("v4l2src device={device} ! image/jpeg,width={width},height={height},framerate={fps}/1 ! rtpjpegpay pt=26 mtu={rtp_mtu} !"))
                }
                (Codec::H264, Encoder::Camera) => {
                    if !camera.offers("h264", *width, *height, *fps) {
                        return Err(format!("The camera has no H.264 at {width}x{height} and {fps} fps."));
                    }
                    tokens(&format!(
                        "uvch264src device={device} name=src auto-start=true rate-control=cbr initial-bitrate={bps} average-bitrate={bps} peak-bitrate={peak} iframe-period=2000 \
                         src.vfsrc ! queue ! fakesink sync=false \
                         src.vidsrc ! queue ! video/x-h264,width={width},height={height},framerate={fps}/1 ! h264parse config-interval=-1 ! mpegtsmux alignment=7 !",
                        bps = kbps * 1000,
                        peak = kbps * 1200
                    ))
                }
                // The bitrate is the camera's own: V4L2 has no common way to set it.
                (Codec::H265, Encoder::Camera) => {
                    if !camera.offers("h265", *width, *height, *fps) {
                        return Err(format!("The camera has no H.265 at {width}x{height} and {fps} fps."));
                    }
                    tokens(&format!(
                        "v4l2src device={device} ! video/x-h265,stream-format=byte-stream,alignment=au,width={width},height={height},framerate={fps}/1 ! h265parse config-interval=-1 ! mpegtsmux alignment=7 !"
                    ))
                }
                (Codec::H265, Encoder::Cpu) => return Err("This node cannot encode H.265; only a camera can.".into()),
                (Codec::H264, Encoder::Cpu) => {
                    let input = if camera.offers("yuyv", *width, *height, *fps) {
                        format!("v4l2src device={device} ! video/x-raw,format=YUY2,width={width},height={height},framerate={fps}/1")
                    } else if camera.offers("mjpeg", *width, *height, *fps) {
                        format!("v4l2src device={device} ! image/jpeg,width={width},height={height},framerate={fps}/1 ! jpegdec")
                    } else {
                        return Err(format!("The camera has no picture at {width}x{height} and {fps} fps."));
                    };
                    tokens(&format!(
                        "{input} ! videoconvert ! video/x-raw,format=I420 ! x264enc tune=zerolatency speed-preset=ultrafast threads=1 bframes=0 bitrate={kbps} vbv-buf-capacity=300 key-int-max={gop} \
                         ! video/x-h264,profile=constrained-baseline ! h264parse config-interval=-1 ! mpegtsmux alignment=7 !",
                        gop = fps * 2
                    ))
                }
            };
            line.extend(tokens(&sink));
            Ok(line)
        }
        Source::File { .. } => {
            let path = file.ok_or("There is no such file.")?;
            let mut line = vec!["filesrc".to_owned(), format!("location={}", path.to_string_lossy()), "!".to_owned()];
            if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ts")) {
                line.extend(tokens("tsparse set-timestamps=true alignment=7 !"));
            } else {
                line.extend(tokens("parsebin ! mpegtsmux alignment=7 !"));
            }
            line.extend(tokens(&format!("udpsink host=127.0.0.1 port={port} sync=true async=false")));
            Ok(line)
        }
        Source::Udp { .. } => Err("A UDP source needs no pipeline.".into()),
    }
}

/* ── the relay ── */

#[derive(Default)]
pub struct Stats {
    pub in_packets: AtomicU64,
    pub in_bytes: AtomicU64,
    pub frames: AtomicU64,
    pub keyframes: AtomicU64,
    /// Packets missing from the stream as it arrived.
    pub lost: AtomicU64,
    /// Datagrams from senders not allowed, too large, or not of the stream's format.
    pub rejected: AtomicU64,
    /// Datagrams that browsers were too slow to take.
    pub preview_missed: AtomicU64,
    /// When the last datagram arrived, in ms since the session started.
    pub last_in_ms: AtomicU64,
    /// Over the last seconds; frames per second times ten.
    pub in_kbps: AtomicU64,
    pub fps_x10: AtomicU64,
}

/// What went to one output.
#[derive(Default)]
struct OutputStats {
    packets: AtomicU64,
    bytes: AtomicU64,
    frames: AtomicU64,
    kbps: AtomicU64,
    /// Not sent: the queue was full, or the datagram waited in it for too long.
    dropped_full: AtomicU64,
    dropped_late: AtomicU64,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl OutputStats {
    fn count(&self, result: std::io::Result<usize>, bytes: usize, frames: u32) {
        match result {
            Ok(_) => {
                self.packets.fetch_add(1, Ordering::Relaxed);
                self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                self.frames.fetch_add(frames.into(), Ordering::Relaxed);
            }
            Err(error) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                *self.last_error.lock().expect("media output lock") = Some(error.to_string());
            }
        }
    }

    fn dropped(&self) -> u64 {
        self.dropped_full.load(Ordering::Relaxed) + self.dropped_late.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsView {
    pub in_packets: u64,
    pub in_bytes: u64,
    /// Over the last seconds, like `fps`.
    pub in_kbps: u64,
    pub fps: f64,
    pub frames: u64,
    pub keyframes: u64,
    pub lost: u64,
    /// Time since the last datagram arrived; null before the first.
    pub silent_ms: Option<u64>,
    pub sent_packets: u64,
    pub dropped: u64,
    pub rejected: u64,
    pub send_errors: u64,
    pub previews: usize,
    pub preview_missed: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutputStatsView {
    pub packets: u64,
    pub bytes: u64,
    pub frames: u64,
    pub kbps: u64,
    pub dropped_full: u64,
    pub dropped_late: u64,
    pub errors: u64,
    pub last_error: Option<String>,
}

/// What browsers receive on the preview socket.
#[derive(Clone, Debug)]
pub enum PreviewEvent {
    /// The stream's format, once known; sent again to each new browser.
    Format(Format),
    Packet(Bytes),
    Stopped,
}

/// Pacing for one output: a datagram leaves no sooner than the bits before it allow at `kbps`.
pub struct Pace {
    bits_per_ms: f64,
    next: Instant,
}

impl Pace {
    pub fn new(kbps: u32) -> Self {
        Pace { bits_per_ms: f64::from(kbps.max(64)), next: Instant::now() }
    }

    /// How long to wait at `now` before sending `bytes`.
    pub fn wait(&mut self, bytes: usize, now: Instant) -> Duration {
        let start = self.next.max(now);
        self.next = start + Duration::from_secs_f64(bytes as f64 * 8.0 / self.bits_per_ms / 1000.0);
        start - now
    }
}

/// Cuts an MPEG-TS datagram into datagrams of whole TS packets that fit `mtu`.
pub fn ts_chunks(datagram: &[u8], mtu: u32) -> impl Iterator<Item = &[u8]> {
    let per = ((mtu as usize).saturating_sub(28) / TS_PACKET).max(1) * TS_PACKET;
    datagram.chunks(per)
}

/// Who may feed a session: loopback for a GStreamer child, VPN peers for a received stream.
pub type Allow = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// A datagram waiting for its turn: when it arrived and the frames counted in it.
type Queued = (Instant, Bytes, u32);

/// Sends one paced output from its queue, dropping what waited too long.
async fn paced(mut queue: mpsc::Receiver<Queued>, socket: Arc<UdpSocket>, address: SocketAddr, kbps: u32, stats: Arc<OutputStats>) {
    let mut pace = Pace::new(kbps);
    while let Some((arrived, data, frames)) = queue.recv().await {
        if arrived.elapsed() > MAX_LAG {
            stats.dropped_late.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let wait = pace.wait(data.len(), Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        stats.count(socket.send_to(&data, address).await, data.len(), frames);
    }
}

struct Relay {
    started: Instant,
    input: UdpSocket,
    allow: Allow,
    outputs: Vec<(Output, Arc<OutputStats>)>,
    mtu: u32,
    pace_kbps: u32,
    stats: Arc<Stats>,
    preview: broadcast::Sender<PreviewEvent>,
    format: Arc<Mutex<Option<Format>>>,
    log: Arc<EventLog>,
}

/// Things to say only once in a session.
#[derive(Default)]
struct Noted(Vec<(IpAddr, &'static str)>);

impl Noted {
    fn first(&mut self, from: IpAddr, what: &'static str) -> bool {
        let new = self.0.len() < MAX_NOTED && !self.0.contains(&(from, what));
        if new {
            self.0.push((from, what));
        }
        new
    }
}

impl Relay {
    fn reject(&self, noted: &mut Noted, from: IpAddr, why: &'static str) {
        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
        if noted.first(from, why) {
            self.log.warn(Origin::Stream, format!("Data from {from} is ignored: {why}."));
        }
    }

    async fn run(self) {
        let send = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => Arc::new(socket),
            Err(error) => {
                self.log.error(Origin::Stream, format!("No socket to send on: {error}. The stream cannot run."));
                return;
            }
        };
        // Each output to another node has its own paced queue, so neither the preview nor the
        // other outputs wait for the radio.
        let mut queues = Vec::new();
        let mut hosts = Vec::new();
        let mut workers = Vec::new();
        for (output, stats) in &self.outputs {
            match output {
                Output::Peer { address, .. } => {
                    let (sender, receiver) = mpsc::channel(PACE_QUEUE);
                    workers.push(tokio::spawn(paced(receiver, send.clone(), *address, self.pace_kbps, stats.clone())));
                    queues.push((sender, stats));
                }
                Output::Host { address } => hosts.push((*address, stats)),
            }
        }
        let _workers = AbortOnDrop(workers);
        let mut buffer = vec![0u8; 65536];
        let mut noted = Noted::default();
        let mut senders: Vec<IpAddr> = Vec::new();
        let mut inspector = Inspector::default();
        loop {
            let (length, from) = match self.input.recv_from(&mut buffer).await {
                Ok((length, from)) => (length, from.ip()),
                Err(error) => {
                    self.log.error(Origin::Stream, format!("Receiving the stream failed: {error}. Trying again."));
                    tokio::time::sleep(RETRY_AFTER).await;
                    continue;
                }
            };
            let datagram = &buffer[..length];
            if length > MAX_DATAGRAM {
                self.reject(&mut noted, from, "its packets are too large");
                continue;
            }
            if !(self.allow)(from) {
                self.reject(&mut noted, from, "it is not a node of this network");
                continue;
            }
            let Some(kind) = sniff(datagram) else {
                self.reject(&mut noted, from, "it is neither MPEG-TS nor RTP/JPEG");
                continue;
            };
            let known = {
                let mut known = self.format.lock().expect("media format lock");
                let before = *known;
                known.get_or_insert(kind);
                before
            };
            match known {
                None => {
                    let _ = self.preview.send(PreviewEvent::Format(kind));
                    self.log.info(Origin::Stream, format!("The first data came after {:.1} s: {} from {from}.", self.started.elapsed().as_secs_f32(), kind.name()));
                }
                Some(format) if format != kind => {
                    self.reject(&mut noted, from, "its format is not the one this stream began with, so stop and start here to follow it");
                    continue;
                }
                Some(_) => {}
            }
            if !senders.contains(&from) && senders.len() < MAX_NOTED {
                if !senders.is_empty() {
                    self.log.warn(Origin::Stream, format!("{from} sends to this stream too, besides {}: two streams on one port break the picture.", senders[0]));
                }
                senders.push(from);
            }
            let seen = inspector.see(kind, datagram);
            self.stats.in_packets.fetch_add(1, Ordering::Relaxed);
            self.stats.in_bytes.fetch_add(length as u64, Ordering::Relaxed);
            self.stats.frames.fetch_add(seen.frames.into(), Ordering::Relaxed);
            self.stats.keyframes.fetch_add(seen.keyframes.into(), Ordering::Relaxed);
            self.stats.lost.fetch_add(seen.lost.into(), Ordering::Relaxed);
            // Never 0, which stands for "nothing yet".
            self.stats.last_in_ms.store((self.started.elapsed().as_millis() as u64).max(1), Ordering::Relaxed);
            let data = Bytes::copy_from_slice(datagram);
            if self.preview.receiver_count() > 0 {
                let _ = self.preview.send(PreviewEvent::Packet(data.clone()));
            }
            for (address, stats) in &hosts {
                // Hosts are on a local network: the datagram goes as it came.
                stats.count(send.send_to(&data, address).await, length, seen.frames);
            }
            if queues.is_empty() {
                continue;
            }
            let arrived = Instant::now();
            let parts: Vec<(Bytes, u32)> =
                if kind == Format::Mpegts { ts_chunks(&data, self.mtu).map(|part| (data.slice_ref(part), frames_in(kind, part))).collect() } else { vec![(data, seen.frames)] };
            for (queue, stats) in &queues {
                for (part, frames) in &parts {
                    if queue.try_send((arrived, part.clone(), *frames)).is_err() {
                        stats.dropped_full.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.iter().for_each(tokio::task::JoinHandle::abort);
    }
}

/* ── watching the stream ── */

/// Totals at one moment, to tell rates and losses from the difference.
#[derive(Clone, Default)]
struct Totals {
    packets: u64,
    bytes: u64,
    frames: u64,
    lost: u64,
    /// Bytes sent, dropped and failed for each output.
    outputs: Vec<(u64, u64, u64)>,
}

/// Looks at a session every second: measures its rates, and logs when the data stops, comes
/// back, gets lost or cannot be sent.
struct Monitor {
    started: Instant,
    stats: Arc<Stats>,
    outputs: Vec<(Output, Arc<OutputStats>)>,
    format: Arc<Mutex<Option<Format>>>,
    child: Arc<Child>,
    log: Arc<EventLog>,
    pace_kbps: u32,
    consumer: bool,
}

impl Monitor {
    fn totals(&self) -> Totals {
        let load = |value: &AtomicU64| value.load(Ordering::Relaxed);
        Totals {
            packets: load(&self.stats.in_packets),
            bytes: load(&self.stats.in_bytes),
            frames: load(&self.stats.frames),
            lost: load(&self.stats.lost),
            outputs: self.outputs.iter().map(|(_, stats)| (load(&stats.bytes), stats.dropped(), load(&stats.errors))).collect(),
        }
    }

    async fn run(self) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut samples: VecDeque<(Instant, Totals)> = VecDeque::new();
        let mut losses = self.totals();
        let mut failing = vec![false; self.outputs.len()];
        let mut silent_since: Option<Instant> = None;
        let mut waited = false;
        let mut seconds = 0;
        loop {
            tick.tick().await;
            seconds += 1;
            let totals = self.totals();
            samples.push_back((Instant::now(), totals.clone()));
            if samples.len() > RATE_SECONDS + 1 {
                samples.pop_front();
            }
            self.measure(&samples);
            self.check_sending(&samples, &mut failing);
            if seconds % LOSS_SECONDS == 0 {
                self.report_losses(&losses, &totals);
                losses = totals;
            }
            // A file that played to its end is rightly silent.
            if !self.child.ended.load(Ordering::Relaxed) {
                self.check_silence(&mut silent_since, &mut waited);
            }
        }
    }

    fn measure(&self, samples: &VecDeque<(Instant, Totals)>) {
        let (Some((from, first)), Some((to, last))) = (samples.front(), samples.back()) else { return };
        let ms = to.duration_since(*from).as_millis() as u64;
        if ms == 0 {
            return;
        }
        self.stats.in_kbps.store((last.bytes - first.bytes) * 8 / ms, Ordering::Relaxed);
        self.stats.fps_x10.store((last.frames - first.frames) * 10_000 / ms, Ordering::Relaxed);
        for (index, (_, stats)) in self.outputs.iter().enumerate() {
            stats.kbps.store((last.outputs[index].0 - first.outputs[index].0) * 8 / ms, Ordering::Relaxed);
        }
    }

    fn check_silence(&self, silent_since: &mut Option<Instant>, waited: &mut bool) {
        let last = self.stats.last_in_ms.load(Ordering::Relaxed);
        if last == 0 {
            if !*waited && self.started.elapsed() >= FIRST_DATA {
                *waited = true;
                let message = if self.consumer { "Nothing has arrived yet. Check that the other node streams to this one, on this port." } else { "The source has given no video yet." };
                self.log.warn(Origin::Stream, message);
            }
            return;
        }
        let last_at = self.started + Duration::from_millis(last);
        match *silent_since {
            None if last_at.elapsed() >= SILENT_AFTER => {
                *silent_since = Some(last_at);
                let message = if self.consumer { "Nothing arrives from the sender any more." } else { "The source gives no video any more, although it has not reported an error." };
                self.log.error(Origin::Stream, message);
            }
            Some(since) if last_at > since => {
                *silent_since = None;
                self.log.info(Origin::Stream, format!("Video is back after {} s.", since.elapsed().as_secs()));
            }
            _ => {}
        }
    }

    fn check_sending(&self, samples: &VecDeque<(Instant, Totals)>, failing: &mut [bool]) {
        let (Some((_, first)), Some((_, last))) = (samples.front(), samples.back()) else { return };
        for (index, (output, stats)) in self.outputs.iter().enumerate() {
            let (sent, errors) = (last.outputs[index].0 - first.outputs[index].0, last.outputs[index].2 - first.outputs[index].2);
            if errors > 0 && !failing[index] {
                failing[index] = true;
                let error = stats.last_error.lock().expect("media output lock").clone().unwrap_or_default();
                self.log.error(Origin::Stream, format!("Sending to {} fails: {error}.", output.describe()));
            } else if errors == 0 && sent > 0 && failing[index] {
                failing[index] = false;
                self.log.info(Origin::Stream, format!("Sending to {} works again.", output.describe()));
            }
        }
    }

    fn report_losses(&self, before: &Totals, now: &Totals) {
        let lost = now.lost - before.lost;
        if lost > 0 {
            let packets = match *self.format.lock().expect("media format lock") {
                Some(Format::Mpegts) => (now.bytes - before.bytes) / TS_PACKET as u64,
                _ => now.packets - before.packets,
            };
            let share = lost as f64 * 100.0 / (lost + packets) as f64;
            let place = if self.consumer { "on the way here" } else { "between GStreamer and the hub" };
            self.log.warn(Origin::Stream, format!("{lost} packets ({share:.1} %) were lost {place} in the last {LOSS_SECONDS} s."));
        }
        for (index, (output, _)) in self.outputs.iter().enumerate() {
            let dropped = now.outputs[index].1 - before.outputs[index].1;
            if dropped > 0 {
                let kbps = self.stats.in_kbps.load(Ordering::Relaxed);
                self.log.warn(
                    Origin::Stream,
                    format!("{dropped} packets to {} were dropped in the last {LOSS_SECONDS} s: the stream has {kbps} kbit/s and the radio gets at most {}.", output.describe(), self.pace_kbps),
                );
            }
        }
    }
}

/* ── the session ── */

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Running,
    /// The GStreamer child failed; it is started again every few seconds.
    Failed,
    /// A file that is not repeated played to its end.
    Ended,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutputView {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    pub address: String,
    pub stats: OutputStatsView,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionView {
    pub state: State,
    /// `producer` for a camera or file, `consumer` for a UDP source.
    pub role: &'static str,
    pub source: Source,
    pub outputs: Vec<OutputView>,
    pub format: Option<Format>,
    pub started_ts_ms: i64,
    pub stats: StatsView,
    pub error: Option<String>,
}

/// What the GStreamer supervisor reports to the session.
#[derive(Default)]
struct Child {
    error: Mutex<Option<String>>,
    failed: AtomicBool,
    ended: AtomicBool,
}

struct Session {
    source: Source,
    outputs: Vec<(Output, Arc<OutputStats>)>,
    started: Instant,
    started_ts_ms: i64,
    stats: Arc<Stats>,
    format: Arc<Mutex<Option<Format>>>,
    child: Arc<Child>,
    _tasks: AbortOnDrop,
}

/// The node's media: at most one session at a time.
pub struct Media {
    session: Mutex<Option<Session>>,
    preview: broadcast::Sender<PreviewEvent>,
    pub log: Arc<EventLog>,
}

impl Default for Media {
    fn default() -> Self {
        Media { session: Mutex::new(None), preview: broadcast::channel(256).0, log: Arc::default() }
    }
}

/// Everything a start needs, checked by the caller.
pub struct Start {
    pub source: Source,
    pub outputs: Vec<Output>,
    /// For a camera source: the camera as enumerated.
    pub camera: Option<Camera>,
    /// For a file source: its path.
    pub file: Option<PathBuf>,
    pub mtu: u32,
    pub pace_kbps: u32,
    /// For a UDP source: which senders are relayed.
    pub allow: Allow,
}

impl Media {
    /// A preview subscription and the stream's format if already known. Subscribing first means
    /// a format found meanwhile still arrives as an event.
    pub fn subscribe(&self) -> (broadcast::Receiver<PreviewEvent>, Option<Format>) {
        let events = self.preview.subscribe();
        let format = self.session.lock().expect("media lock").as_ref().and_then(|session| *session.format.lock().expect("media format lock"));
        (events, format)
    }

    pub fn previews(&self) -> usize {
        self.preview.receiver_count()
    }

    /// A browser was too slow for `packets` of the stream.
    pub fn preview_missed(&self, packets: u64) {
        if let Some(session) = self.session.lock().expect("media lock").as_ref() {
            session.stats.preview_missed.fetch_add(packets, Ordering::Relaxed);
        }
    }

    pub fn running(&self) -> bool {
        self.session.lock().expect("media lock").is_some()
    }

    pub async fn start(&self, start: Start) -> Result<(), String> {
        if self.running() {
            return Err("busy".into());
        }
        let (bind, allow): (SocketAddr, Allow) = match start.source {
            Source::Udp { port } => ((Ipv4Addr::UNSPECIFIED, port).into(), start.allow),
            _ => ((Ipv4Addr::LOCALHOST, 0).into(), Arc::new(|ip: IpAddr| ip.is_loopback())),
        };
        let input = UdpSocket::bind(bind).await.map_err(|error| format!("Cannot listen on {bind}: {error}."))?;
        let port = input.local_addr().map_err(|error| error.to_string())?.port();
        let pipeline = match &start.source {
            Source::Udp { .. } => None,
            source => Some(pipeline(source, start.camera.as_ref(), start.file.as_deref(), port, start.mtu)?),
        };
        let started = Instant::now();
        let stats = Arc::new(Stats::default());
        let format = Arc::new(Mutex::new(None));
        let child = Arc::new(Child::default());
        let outputs: Vec<(Output, Arc<OutputStats>)> = start.outputs.into_iter().map(|output| (output, Arc::default())).collect();
        let relay = Relay {
            started,
            input,
            allow,
            outputs: outputs.clone(),
            mtu: start.mtu,
            pace_kbps: start.pace_kbps,
            stats: stats.clone(),
            preview: self.preview.clone(),
            format: format.clone(),
            log: self.log.clone(),
        };
        let monitor = Monitor {
            started,
            stats: stats.clone(),
            outputs: outputs.clone(),
            format: format.clone(),
            child: child.clone(),
            log: self.log.clone(),
            pace_kbps: start.pace_kbps,
            consumer: matches!(start.source, Source::Udp { .. }),
        };
        let mut session = self.session.lock().expect("media lock");
        if session.is_some() {
            return Err("busy".into());
        }
        let to = outputs.iter().map(|(output, _)| output.describe()).collect::<Vec<_>>().join(", ");
        self.log.info(Origin::Stream, format!("Started: {}{}.", start.source.describe(), if to.is_empty() { String::new() } else { format!(", to {to}") }));
        let mut tasks = vec![tokio::spawn(relay.run()), tokio::spawn(monitor.run())];
        if let Some(arguments) = pipeline {
            let repeat = matches!(start.source, Source::File { repeat: true, .. });
            tasks.push(tokio::spawn(supervise(arguments, repeat, child.clone(), self.log.clone())));
        }
        let tasks = AbortOnDrop(tasks);
        *session = Some(Session { source: start.source, outputs, started, started_ts_ms: crate::clock::now() * 1000, stats, format, child, _tasks: tasks });
        Ok(())
    }

    pub fn stop(&self) -> bool {
        let Some(session) = self.session.lock().expect("media lock").take() else { return false };
        let _ = self.preview.send(PreviewEvent::Stopped);
        self.log.info(
            Origin::Stream,
            format!("Stopped on request after {} s and {} frames.", session.started.elapsed().as_secs(), session.stats.frames.load(Ordering::Relaxed)),
        );
        true
    }

    pub fn view(&self) -> Option<SessionView> {
        let session = self.session.lock().expect("media lock");
        let session = session.as_ref()?;
        let stats = &session.stats;
        let load = |value: &AtomicU64| value.load(Ordering::Relaxed);
        let last_in_ms = load(&stats.last_in_ms);
        let silent_ms = (session.started.elapsed().as_millis() as u64).saturating_sub(last_in_ms);
        let total = |value: fn(&OutputStats) -> u64| session.outputs.iter().map(|(_, stats)| value(stats)).sum();
        // A child that failed and was started again counts as running once data flows again.
        let state = if session.child.ended.load(Ordering::Relaxed) {
            State::Ended
        } else if session.child.failed.load(Ordering::Relaxed) && silent_ms > 3000 {
            State::Failed
        } else {
            State::Running
        };
        Some(SessionView {
            state,
            role: if matches!(session.source, Source::Udp { .. }) { "consumer" } else { "producer" },
            source: session.source.clone(),
            outputs: session
                .outputs
                .iter()
                .map(|(output, stats)| {
                    let (kind, peer_id, address) = match output {
                        Output::Peer { peer_id, address } => ("peer", Some(peer_id.clone()), address),
                        Output::Host { address } => ("host", None, address),
                    };
                    let stats = OutputStatsView {
                        packets: load(&stats.packets),
                        bytes: load(&stats.bytes),
                        frames: load(&stats.frames),
                        kbps: load(&stats.kbps),
                        dropped_full: load(&stats.dropped_full),
                        dropped_late: load(&stats.dropped_late),
                        errors: load(&stats.errors),
                        last_error: stats.last_error.lock().expect("media output lock").clone(),
                    };
                    OutputView { kind, peer_id, address: address.to_string(), stats }
                })
                .collect(),
            format: *session.format.lock().expect("media format lock"),
            started_ts_ms: session.started_ts_ms,
            stats: StatsView {
                in_packets: load(&stats.in_packets),
                in_bytes: load(&stats.in_bytes),
                in_kbps: load(&stats.in_kbps),
                fps: load(&stats.fps_x10) as f64 / 10.0,
                frames: load(&stats.frames),
                keyframes: load(&stats.keyframes),
                lost: load(&stats.lost),
                silent_ms: (last_in_ms > 0).then_some(silent_ms),
                sent_packets: total(|stats| stats.packets.load(Ordering::Relaxed)),
                dropped: total(OutputStats::dropped),
                rejected: load(&stats.rejected),
                send_errors: total(|stats| stats.errors.load(Ordering::Relaxed)),
                previews: self.preview.receiver_count(),
                preview_missed: load(&stats.preview_missed),
            },
            error: session.child.error.lock().expect("media error lock").clone(),
        })
    }
}

fn gst_command(arguments: &[String]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("nice");
    command.args(["-n", "10", "gst-launch-1.0", "-q", "-e"]).args(arguments).env("GST_DEBUG", GST_DEBUG).env("GST_DEBUG_NO_COLOR", "1").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    // The child dies with the hub, even when the hub exits without unwinding. `nice` execs,
    // and the setting survives the exec.
    #[cfg(target_os = "linux")]
    // SAFETY: prctl is async-signal-safe and only changes the child being started.
    unsafe {
        command.pre_exec(|| if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
    }
    command
}

/// How the child ended, for the log.
fn describe_exit(status: std::io::Result<std::process::ExitStatus>) -> String {
    use std::os::unix::process::ExitStatusExt;
    match status {
        Ok(status) if status.signal() == Some(libc::SIGKILL) => "was killed (perhaps the node ran out of memory)".into(),
        Ok(status) => match (status.signal(), status.code()) {
            (Some(signal), _) => format!("crashed with signal {signal}"),
            (_, code) => format!("ended with code {}", code.unwrap_or_default()),
        },
        Err(error) => format!("was lost: {error}"),
    }
}

/// Runs the GStreamer child at a lower priority than the radio. It is started again after a
/// failure and at the end of a repeated file; the last failure is kept for the session view.
async fn supervise(arguments: Vec<String>, repeat: bool, report: Arc<Child>, log: Arc<EventLog>) {
    let fail = |message: String| {
        *report.error.lock().expect("media error lock") = Some(message);
        report.failed.store(true, Ordering::Relaxed);
    };
    let mut instant_runs = 0;
    loop {
        let mut child = match gst_command(&arguments).spawn() {
            Ok(child) => child,
            Err(error) => {
                log.error(Origin::Gstreamer, format!("GStreamer could not start: {error}."));
                fail(format!("GStreamer could not start: {error}."));
                tokio::time::sleep(RETRY_AFTER).await;
                continue;
            }
        };
        let started = Instant::now();
        log.info(Origin::Gstreamer, format!("GStreamer started: {}", arguments.join(" ")));
        let mut last: VecDeque<String> = VecDeque::new();
        if let Some(stderr) = child.stderr.take() {
            let mut reader = BufReader::new(stderr);
            let mut line = Vec::new();
            let mut speaks = Level::Info;
            while reader.read_until(b'\n', &mut line).await.is_ok_and(|read| read > 0) {
                let text = String::from_utf8_lossy(&line).trim_end().to_owned();
                line.clear();
                let (level, message) = parse_gstreamer(&text);
                // A line without a level goes on about the one before.
                if message.is_empty() {
                    continue;
                }
                if let Some(level) = level {
                    speaks = level;
                }
                let debug = message != text;
                log.add(speaks, Origin::Gstreamer, message);
                if debug {
                    continue;
                }
                if last.len() == STDERR_LINES {
                    last.pop_front();
                }
                last.push_back(text.chars().take(300).collect());
            }
        }
        let status = child.wait().await;
        let clean = status.as_ref().is_ok_and(|status| status.success());
        let exit = describe_exit(status);
        let ran = started.elapsed().as_secs();
        let quick = started.elapsed() < INSTANT_RUN;
        instant_runs = if quick { instant_runs + 1 } else { 0 };
        if clean && !repeat {
            report.ended.store(true, Ordering::Relaxed);
            log.info(Origin::Stream, format!("The file played to its end after {ran} s."));
            return;
        }
        if instant_runs >= INSTANT_RUNS {
            log.error(Origin::Stream, "The stream ends as soon as it starts; it is not started again.");
            fail("The stream ends as soon as it starts; it is not started again.".into());
            return;
        }
        if clean {
            report.failed.store(false, Ordering::Relaxed);
        } else {
            let detail = last.into_iter().collect::<Vec<_>>().join(" ");
            log.error(Origin::Gstreamer, format!("GStreamer {exit} after {ran} s; it is started again in {} s.", RETRY_AFTER.as_secs()));
            fail(if detail.is_empty() { format!("GStreamer {exit}.") } else { detail });
        }
        if quick || !clean {
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BRIO: &str = "ioctl: VIDIOC_ENUM_FMT\n\tType: Video Capture\n\n\t[0]: 'YUYV' (YUYV 4:2:2)\n\t\tSize: Discrete 640x480\n\t\t\tInterval: Discrete 0.033s (30.000 fps)\n\t\t\tInterval: Discrete 0.200s (5.000 fps)\n\t[1]: 'MJPG' (Motion-JPEG, compressed)\n\t\tSize: Discrete 1280x720\n\t\t\tInterval: Discrete 0.033s (30.000 fps)\n\t\t\tInterval: Discrete 0.133s (7.500 fps)\n";

    fn brio() -> Camera {
        Camera { device: "/dev/video0".into(), name: "BRIO".into(), formats: parse_formats(BRIO) }
    }

    fn camera_source(width: u32, height: u32, fps: u32, codec: Codec, encoder: Encoder) -> Source {
        Source::Camera { device: "/dev/video0".into(), width, height, fps, codec, encoder, bitrate_kbps: Some(500) }
    }

    #[test]
    fn camera_formats_are_read_from_v4l2_ctl() {
        let formats = parse_formats(BRIO);
        assert_eq!(formats.len(), 2);
        assert_eq!(formats[1].format, "mjpeg");
        assert_eq!(formats[1].sizes[0], CameraSize { width: 1280, height: 720, fps: vec![30.0, 7.5] });
        assert!(parse_formats("[0]: 'GREY' (8-bit Greyscale)\n\tSize: Discrete 340x340\n").is_empty());
    }

    #[test]
    fn pipelines_follow_the_choice_and_check_the_camera() {
        let camera = brio();
        let line = pipeline(&camera_source(1280, 720, 30, Codec::Mjpeg, Encoder::Camera), Some(&camera), None, 5000, 786).unwrap().join(" ");
        assert!(line.contains("rtpjpegpay pt=26 mtu=758") && line.contains("port=5000"), "{line}");
        let line = pipeline(&camera_source(640, 480, 5, Codec::H264, Encoder::Cpu), Some(&camera), None, 5000, 786).unwrap().join(" ");
        assert!(line.contains("format=YUY2") && line.contains("bitrate=500") && line.contains("key-int-max=10"), "{line}");
        assert!(pipeline(&camera_source(640, 480, 30, Codec::Mjpeg, Encoder::Camera), Some(&camera), None, 5000, 786).is_err());
        assert!(pipeline(&camera_source(640, 480, 30, Codec::H264, Encoder::Camera), Some(&camera), None, 5000, 786).is_err());
    }

    #[tokio::test]
    async fn a_probe_that_runs_out_of_time_is_not_a_failure() {
        assert_eq!(probe("sleep", &["5"], Duration::from_millis(50)).await, Probe::TimedOut);
        assert_eq!(probe("false", &[], PROBE_TIMEOUT).await, Probe::Failed);
        assert_eq!(probe("no-such-program", &[], PROBE_TIMEOUT).await, Probe::Failed);
        assert_eq!(probe("echo", &["yes"], PROBE_TIMEOUT).await, Probe::Output("yes\n".into()));
    }

    #[test]
    fn h265_comes_only_from_a_camera_that_encodes_it() {
        let listing = "\t[0]: 'HEVC' (HEVC, compressed)\n\t\tSize: Discrete 640x360\n\t\t\tInterval: Discrete 0.067s (15.000 fps)\n";
        let camera = Camera { device: "/dev/video10".into(), name: "H.265 camera".into(), formats: parse_formats(listing) };
        assert_eq!(camera.formats[0].format, "h265");
        let build = |camera: &Camera, fps, encoder| pipeline(&camera_source(640, 360, fps, Codec::H265, encoder), Some(camera), None, 5000, 786);
        let line = build(&camera, 15, Encoder::Camera).unwrap().join(" ");
        assert_eq!(
            line,
            "v4l2src device=/dev/video10 ! video/x-h265,stream-format=byte-stream,alignment=au,width=640,height=360,framerate=15/1 ! h265parse config-interval=-1 ! mpegtsmux alignment=7 ! \
             udpsink host=127.0.0.1 port=5000 sync=false async=false"
        );
        assert!(build(&camera, 30, Encoder::Camera).is_err());
        assert!(build(&camera, 15, Encoder::Cpu).is_err());
        assert!(build(&brio(), 30, Encoder::Camera).is_err());
    }

    #[test]
    fn file_paths_stay_one_argument_and_names_are_plain() {
        let source = Source::File { name: "clip.ts".into(), repeat: false };
        let line = pipeline(&source, None, Some(Path::new("/usr/local/media/clip.ts")), 5000, 786).unwrap();
        assert_eq!(line[1], "location=/usr/local/media/clip.ts");
        assert!(valid_file_name("demo-720p_30.ts"));
        for bad in ["", ".hidden.ts", "-x.ts", "a b.ts", "a\tb.ts", "a/b.ts", "a\u{a0}b.ts", "x!y.ts"] {
            assert!(!valid_file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn streams_are_recognised_and_ts_fits_the_mtu() {
        assert_eq!(sniff(&[0x47; 1316]), Some(Format::Mpegts));
        assert_eq!(sniff(&[0x80, 26, 0, 0]), Some(Format::RtpJpeg));
        assert_eq!(sniff(&[0x80, 96, 0, 0]), None);
        let chunks: Vec<usize> = ts_chunks(&[0x47; 1316], 786).map(<[u8]>::len).collect();
        assert_eq!(chunks, vec![752, 564]);
    }

    #[test]
    fn silence_and_its_end_are_logged_once() {
        let (stats, log) = (Arc::new(Stats::default()), Arc::new(EventLog::default()));
        let mut monitor = Monitor {
            started: Instant::now() - Duration::from_secs(60),
            stats: stats.clone(),
            outputs: Vec::new(),
            format: Arc::default(),
            child: Arc::default(),
            log: log.clone(),
            pace_kbps: 1200,
            consumer: true,
        };
        let (mut since, mut waited) = (None, false);
        let mut look = |monitor: &Monitor| {
            monitor.check_silence(&mut since, &mut waited);
            monitor.check_silence(&mut since, &mut waited);
            log.view(None, 0).events.last().map(|event| event.message.clone()).unwrap_or_default()
        };
        assert!(look(&monitor).starts_with("Nothing has arrived yet."));
        stats.last_in_ms.store(20_000, Ordering::Relaxed);
        assert!(look(&monitor).starts_with("Nothing arrives"));
        stats.last_in_ms.store(monitor.started.elapsed().as_millis() as u64, Ordering::Relaxed);
        assert_eq!(look(&monitor), "Video is back after 40 s.");
        assert_eq!(log.view(None, 0).events.len(), 3);
        monitor.consumer = false;
        stats.lost.store(5, Ordering::Relaxed);
        stats.in_packets.store(95, Ordering::Relaxed);
        monitor.report_losses(&Totals::default(), &monitor.totals());
        assert!(look(&monitor).starts_with("5 packets (5.0 %) were lost"));
    }

    #[test]
    fn pacing_spreads_datagrams_at_the_rate() {
        let mut pace = Pace::new(1000);
        let now = Instant::now();
        assert_eq!(pace.wait(1000, now), Duration::ZERO);
        let second = pace.wait(1000, now);
        assert!(second > Duration::from_micros(7900) && second < Duration::from_micros(8100), "{second:?}");
        // Time that passed idle is not saved up as a burst.
        assert_eq!(pace.wait(1000, now + Duration::from_secs(1)), Duration::ZERO);
    }

    #[tokio::test]
    async fn the_relay_cuts_ts_for_peers_and_rejects_the_rest() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let input = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let to = input.local_addr().unwrap();
        let stats = Arc::new(Stats::default());
        let (output, log) = (Arc::new(OutputStats::default()), Arc::new(EventLog::default()));
        let relay = Relay {
            started: Instant::now(),
            input,
            allow: Arc::new(|ip: IpAddr| ip.is_loopback()),
            outputs: vec![(Output::Peer { peer_id: "p".into(), address: peer.local_addr().unwrap() }, output.clone())],
            mtu: 786,
            pace_kbps: 100_000,
            stats: stats.clone(),
            preview: broadcast::channel(16).0,
            format: Arc::new(Mutex::new(None)),
            log: log.clone(),
        };
        let task = tokio::spawn(relay.run());
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender.send_to(&[0x47; 1316], to).await.unwrap();
        // Another format than the stream's, and an oversized datagram.
        sender.send_to(&[0x80, 26, 0, 0], to).await.unwrap();
        sender.send_to(&[0u8; 3000], to).await.unwrap();
        let mut buffer = [0u8; 2048];
        let first = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer)).await.unwrap().unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer)).await.unwrap().unwrap();
        assert_eq!((first, second), (752, 564));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(stats.rejected.load(Ordering::Relaxed), 2);
        assert_eq!((output.packets.load(Ordering::Relaxed), output.bytes.load(Ordering::Relaxed)), (2, 1316));
        let events = log.view(None, 0).events;
        assert_eq!(events.iter().filter(|event| event.level == Level::Warn).count(), 2, "{events:?}");
        task.abort();
    }
}
