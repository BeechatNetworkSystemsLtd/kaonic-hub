//! Counts the video frames in a stream and the packets missing from it, from packet headers only.

use super::{Format, TS_PACKET};

/// Program ids followed in one MPEG-TS stream.
const MAX_PIDS: usize = 16;
const NULL_PID: u16 = 0x1fff;
/// Carries the program table, which every muxer writes first.
const PAT_PID: u16 = 0;
/// A larger jump in RTP numbers is a sender that started again, not loss.
const MAX_RTP_GAP: u16 = 3000;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Seen {
    pub frames: u32,
    pub keyframes: u32,
    /// Packets missing before these: TS packets for MPEG-TS, datagrams for RTP. MPEG-TS numbers
    /// packets modulo 16, so a long gap counts as less than it was.
    pub lost: u32,
}

struct TsHeader {
    pid: u16,
    counter: u8,
    has_payload: bool,
    /// The sender says the numbering starts again here.
    restarts: bool,
    frame: bool,
    keyframe: bool,
}

fn ts_header(packet: &[u8; TS_PACKET]) -> Option<TsHeader> {
    if packet[0] != 0x47 {
        return None;
    }
    let has_payload = packet[3] & 0x10 != 0;
    let (mut payload, mut flags) = (4, 0);
    if packet[3] & 0x20 != 0 {
        payload = 5 + usize::from(packet[4]);
        flags = if packet[4] > 0 { packet[5] } else { 0 };
    }
    // A video access unit starts with a PES header of a video stream id.
    let frame = has_payload && packet[1] & 0x40 != 0 && matches!(packet.get(payload..payload + 4), Some([0, 0, 1, 0xe0..=0xef]));
    Some(TsHeader { pid: u16::from(packet[1] & 0x1f) << 8 | u16::from(packet[2]), counter: packet[3] & 0x0f, has_payload, restarts: flags & 0x80 != 0, frame, keyframe: frame && flags & 0x40 != 0 })
}

fn ts_headers(datagram: &[u8]) -> impl Iterator<Item = TsHeader> {
    datagram.as_chunks::<TS_PACKET>().0.iter().filter_map(ts_header)
}

/// The frames that begin (MPEG-TS) or end (RTP/JPEG) in one datagram.
pub fn frames_in(format: Format, datagram: &[u8]) -> u32 {
    match format {
        Format::Mpegts => ts_headers(datagram).filter(|header| header.frame).count() as u32,
        Format::RtpJpeg => u32::from(datagram.get(1).is_some_and(|byte| byte & 0x80 != 0)),
    }
}

/// Follows one stream.
#[derive(Default)]
pub struct Inspector {
    counters: Vec<(u16, u8)>,
    /// RTP: the sender's id and the number expected next.
    rtp: Option<(u32, u16)>,
}

impl Inspector {
    pub fn see(&mut self, format: Format, datagram: &[u8]) -> Seen {
        match format {
            Format::Mpegts => self.see_ts(datagram),
            Format::RtpJpeg => self.see_rtp(datagram),
        }
    }

    fn see_ts(&mut self, datagram: &[u8]) -> Seen {
        let mut seen = Seen::default();
        for header in ts_headers(datagram) {
            seen.frames += u32::from(header.frame);
            seen.keyframes += u32::from(header.keyframe);
            if !header.has_payload || header.pid == NULL_PID {
                continue;
            }
            // A muxer that starts again numbers from 0, program table first. Taken for a start
            // only out of order: after 15 it is simply the next one.
            if header.pid == PAT_PID && header.counter == 0 && self.counters.iter().any(|&(pid, last)| pid == PAT_PID && last != 15) {
                self.counters.clear();
            }
            let room = self.counters.len() < MAX_PIDS;
            match self.counters.iter_mut().find(|(pid, _)| *pid == header.pid) {
                Some((_, last)) => {
                    // The same number again is a repeated packet, which the format allows.
                    if !header.restarts && header.counter != *last {
                        seen.lost += u32::from(header.counter.wrapping_sub(*last).wrapping_sub(1) & 0x0f);
                    }
                    *last = header.counter;
                }
                None if room => self.counters.push((header.pid, header.counter)),
                None => {}
            }
        }
        seen
    }

    fn see_rtp(&mut self, datagram: &[u8]) -> Seen {
        let mut seen = Seen { frames: frames_in(Format::RtpJpeg, datagram), ..Seen::default() };
        // Every JPEG picture stands alone.
        seen.keyframes = seen.frames;
        let Some(header) = datagram.get(..12) else { return seen };
        let number = u16::from_be_bytes([header[2], header[3]]);
        let sender = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        let next = number.wrapping_add(1);
        match self.rtp {
            Some((known, expected)) if known == sender => {
                let gap = number.wrapping_sub(expected);
                if gap < MAX_RTP_GAP {
                    seen.lost = u32::from(gap);
                    self.rtp = Some((sender, next));
                } else if gap < u16::MAX - 100 {
                    self.rtp = Some((sender, next));
                }
                // Else it arrived late, and was counted as lost already.
            }
            _ => self.rtp = Some((sender, next)),
        }
        seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(counter: u8, start: bool, key: bool) -> Vec<u8> {
        let mut packet = vec![0u8; TS_PACKET];
        packet[..6].copy_from_slice(&[0x47, if start { 0x41 } else { 0x01 }, 0, 0x30 | counter, 1, if key { 0x40 } else { 0 }]);
        if start {
            packet[6..10].copy_from_slice(&[0, 0, 1, 0xe0]);
        }
        packet
    }

    #[test]
    fn ts_frames_keyframes_and_gaps_are_counted() {
        let mut inspector = Inspector::default();
        let datagram = [ts(14, true, true), ts(15, false, false), ts(0, false, false)].concat();
        assert_eq!(inspector.see(Format::Mpegts, &datagram), Seen { frames: 1, keyframes: 1, lost: 0 });
        // 1 and 2 are missing; the repeat of 3 is not a gap.
        let datagram = [ts(3, true, false), ts(3, false, false)].concat();
        assert_eq!(inspector.see(Format::Mpegts, &datagram), Seen { frames: 1, keyframes: 0, lost: 2 });
        assert_eq!(frames_in(Format::Mpegts, &datagram), 1);
    }

    #[test]
    fn a_stream_that_starts_again_is_not_loss() {
        // Program id 0 is the program table, 0x100 the video.
        let packet = |pid: u16, counter: u8| {
            let mut packet = ts(counter, false, false);
            packet[1..3].copy_from_slice(&pid.to_be_bytes());
            packet
        };
        let mut inspector = Inspector::default();
        let mut lost = |packets: &[(u16, u8)]| inspector.see(Format::Mpegts, &packets.iter().flat_map(|&(pid, counter)| packet(pid, counter)).collect::<Vec<_>>()).lost;
        assert_eq!(lost(&[(0, 0), (0x100, 0), (0x100, 1), (0, 1), (0x100, 2)]), 0);
        assert_eq!(lost(&[(0, 0), (0x100, 0)]), 0, "the clip repeats");
        assert_eq!(lost(&[(0x100, 3)]), 2, "loss after it still counts");
    }

    #[test]
    fn broken_ts_headers_are_harmless() {
        let mut packet = ts(0, true, true);
        packet[4] = 255;
        assert_eq!(Inspector::default().see(Format::Mpegts, &packet).frames, 0);
        assert_eq!(Inspector::default().see(Format::Mpegts, &[0x47; 100]), Seen::default());
    }

    #[test]
    fn rtp_gaps_are_counted_and_late_packets_are_not() {
        let packet = |number: u16, sender: u8, last: bool| {
            let mut packet = vec![0x80, if last { 0x9a } else { 0x1a }, 0, 0, 0, 0, 0, 0, 0, 0, 0, sender, 0];
            packet[2..4].copy_from_slice(&number.to_be_bytes());
            packet
        };
        let mut inspector = Inspector::default();
        let mut see = |number, sender, last| inspector.see(Format::RtpJpeg, &packet(number, sender, last));
        assert_eq!(see(65535, 1, false).lost, 0);
        assert_eq!(see(2, 1, true), Seen { frames: 1, keyframes: 1, lost: 2 });
        assert_eq!(see(1, 1, false).lost, 0);
        assert_eq!(see(3, 1, false).lost, 0);
        assert_eq!(see(40000, 1, false).lost, 0);
        assert_eq!(see(9, 2, false).lost, 0);
        assert_eq!(inspector.see(Format::RtpJpeg, &[0x80, 26]).lost, 0);
    }
}
