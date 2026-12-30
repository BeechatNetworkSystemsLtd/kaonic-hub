//! What happened to this node's streams, kept across sessions so that the reason a stream ended
//! can still be read after it stopped. Each event also goes to the hub's own log.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::Serialize;

use crate::clock::now_ms;

const EVENTS: usize = 300;
/// GStreamer can warn at every frame: its events may take only this many of the places.
const GSTREAMER_EVENTS: usize = 100;
const MESSAGE_CHARS: usize = 500;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Stream,
    Gstreamer,
    Preview,
}

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub id: u64,
    /// When it last happened, by this node's clock.
    pub at_ms: i64,
    /// When it first happened.
    pub first_ms: i64,
    pub level: Level,
    pub origin: Origin,
    pub message: String,
    /// How often it happened: repeated GStreamer messages are one event.
    pub count: u32,
    /// Grows with every change, so a reader can ask for what is new to it.
    #[serde(skip)]
    seq: u64,
    #[serde(skip)]
    key: String,
}

#[derive(Debug, Serialize)]
pub struct LogView {
    /// Identifies this log; another value means the hub was restarted and the log began again.
    pub log: i64,
    pub seq: u64,
    pub now_ms: i64,
    pub events: Vec<Event>,
}

struct Inner {
    log: i64,
    seq: u64,
    events: VecDeque<Event>,
}

pub struct EventLog(Mutex<Inner>);

/// A message without its digits, which differ between repeats (buffer numbers, times).
fn repeat_key(message: &str) -> String {
    message.chars().filter(|c| !c.is_ascii_digit()).collect()
}

impl Default for EventLog {
    fn default() -> Self {
        EventLog(Mutex::new(Inner { log: now_ms(), seq: 0, events: VecDeque::new() }))
    }
}

impl EventLog {
    pub fn info(&self, origin: Origin, message: impl Into<String>) {
        self.add(Level::Info, origin, message.into());
    }

    pub fn warn(&self, origin: Origin, message: impl Into<String>) {
        self.add(Level::Warn, origin, message.into());
    }

    pub fn error(&self, origin: Origin, message: impl Into<String>) {
        self.add(Level::Error, origin, message.into());
    }

    pub fn add(&self, level: Level, origin: Origin, message: String) {
        let message: String = message.chars().take(MESSAGE_CHARS).collect();
        let mut inner = self.0.lock().expect("media log lock");
        inner.seq += 1;
        let seq = inner.seq;
        let key = if origin == Origin::Gstreamer { repeat_key(&message) } else { String::new() };
        if origin == Origin::Gstreamer
            && let Some(at) = inner.events.iter().position(|event| event.origin == origin && event.level == level && event.key == key)
        {
            let mut event = inner.events.remove(at).expect("found above");
            event.at_ms = now_ms();
            event.count = event.count.saturating_add(1);
            event.message = message;
            event.seq = seq;
            inner.events.push_back(event);
            return;
        }
        match level {
            Level::Info => log::info!("media: {message}"),
            Level::Warn | Level::Error => log::warn!("media: {message}"),
        }
        if origin == Origin::Gstreamer && inner.events.iter().filter(|event| event.origin == origin).count() >= GSTREAMER_EVENTS {
            let oldest = inner.events.iter().position(|event| event.origin == origin).expect("counted above");
            inner.events.remove(oldest);
        }
        if inner.events.len() >= EVENTS {
            inner.events.pop_front();
        }
        inner.events.push_back(Event { id: seq, at_ms: now_ms(), first_ms: now_ms(), level, origin, message, count: 1, seq, key });
    }

    /// The events changed after `after` in log `log`, oldest first; all of them for another log.
    pub fn view(&self, log: Option<i64>, after: u64) -> LogView {
        let inner = self.0.lock().expect("media log lock");
        let after = if log == Some(inner.log) { after } else { 0 };
        LogView { log: inner.log, seq: inner.seq, now_ms: now_ms(), events: inner.events.iter().filter(|event| event.seq > after).cloned().collect() }
    }
}

/// Reads one line of GStreamer's output: its level and what it says, without the time, process
/// and thread in front of debug lines. `None` as the level for lines that continue another.
pub fn parse_gstreamer(line: &str) -> (Option<Level>, String) {
    if line.starts_with("ERROR") {
        return (Some(Level::Error), line.to_owned());
    }
    if line.starts_with("WARNING") {
        return (Some(Level::Warn), line.to_owned());
    }
    let mut rest = line;
    let mut fields = Vec::new();
    for _ in 0..6 {
        rest = rest.trim_start();
        let end = rest.find(' ').unwrap_or(rest.len());
        fields.push(&rest[..end]);
        rest = &rest[end..];
    }
    // Time, process, thread, level, category, source position.
    let level = match (fields[0].split(':').count(), fields[3]) {
        (3, "ERROR") => Level::Error,
        (3, "WARN" | "FIXME") => Level::Warn,
        _ => return (None, line.to_owned()),
    };
    // The position ends in the function and the element: `file.c:12:function:<element>`.
    let place = fields[5].splitn(4, ':').nth(3).unwrap_or_default().trim_matches(['<', '>']);
    let place = if place.is_empty() { fields[4] } else { place };
    (Some(level), format!("{place}: {}", rest.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gstreamer_repeats_are_one_event_and_others_are_not() {
        let log = EventLog::default();
        log.warn(Origin::Gstreamer, "buffer 1 is late");
        log.info(Origin::Stream, "Video is back.");
        let first = log.view(None, 0);
        log.warn(Origin::Gstreamer, "buffer 2 is late");
        log.info(Origin::Stream, "Video is back.");
        let new = log.view(Some(first.log), first.seq);
        assert_eq!(new.events.len(), 2);
        assert_eq!((new.events[0].count, new.events[0].message.as_str(), new.events[0].id), (2, "buffer 2 is late", first.events[0].id));
        assert_eq!(log.view(None, 0).events.len(), 3);
        assert!(log.view(Some(first.log), new.seq).events.is_empty());
        // A reader of a log from before a restart gets everything.
        assert_eq!(log.view(Some(first.log - 1), new.seq).events.len(), 3);
    }

    #[test]
    fn the_log_is_bounded_and_gstreamer_cannot_fill_it() {
        let log = EventLog::default();
        log.info(Origin::Stream, "Started.");
        for i in 0..GSTREAMER_EVENTS * 2 {
            log.warn(Origin::Gstreamer, "x".repeat(i + 1));
        }
        let view = log.view(None, 0);
        assert_eq!((view.events.len(), view.events[0].message.as_str()), (GSTREAMER_EVENTS + 1, "Started."));
        for _ in 0..EVENTS * 2 {
            log.info(Origin::Stream, "again");
        }
        assert_eq!(log.view(None, 0).events.len(), EVENTS);
    }

    #[test]
    fn gstreamer_lines_are_read() {
        let line = "0:00:02.386620624   607 0xb5c00600 WARN              rtpjpegpay gstrtpjpegpay.c:627:gst_rtp_jpeg_pay_read_sof:<rtpjpegpay0> warning: Invalid component";
        assert_eq!(parse_gstreamer(line), (Some(Level::Warn), "rtpjpegpay0: warning: Invalid component".into()));
        assert_eq!(parse_gstreamer("ERROR: from element /GstPipeline:pipeline0: busy").0, Some(Level::Error));
        assert_eq!(parse_gstreamer("Additional debug info:"), (None, "Additional debug info:".into()));
        assert_eq!(parse_gstreamer(""), (None, String::new()));
        assert_eq!(parse_gstreamer("é à ü").0, None);
    }
}
