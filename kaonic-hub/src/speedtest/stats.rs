//! The measuring: what a receiver counts, how a sender paces itself, and the rules for when
//! a test may start. Pure, with the clock passed in.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::wire::Report;

/// Sequence numbers remembered for spotting duplicates; later ones are counted unchecked.
const SEEN_MAX: u32 = 1 << 22;

/// What the receiving side of a datagram test counts.
#[derive(Debug, Default)]
pub struct Receiver {
    pub bytes: u64,
    pub packets: u32,
    pub ooo: u32,
    pub duplicates: u32,
    highest: Option<u32>,
    seen: Vec<u64>,
    /// RFC 3550 interarrival jitter, in microseconds, and the last transit time it came from.
    jitter: f64,
    last_transit: Option<i64>,
}

impl Receiver {
    /// A DATA message of `len` bytes, sent at `sent_us` on the sender's clock and received at
    /// `arrived_us` on ours. The clocks need not agree: only differences count.
    pub fn on_data(&mut self, seq: u32, sent_us: u32, arrived_us: u64, len: usize) {
        if seq < SEEN_MAX {
            let (word, bit) = ((seq / 64) as usize, seq % 64);
            if self.seen.len() <= word {
                self.seen.resize(word + 1, 0);
            }
            if self.seen[word] & (1 << bit) != 0 {
                self.duplicates += 1;
                return;
            }
            self.seen[word] |= 1 << bit;
        }
        self.bytes += len as u64;
        self.packets += 1;
        match self.highest {
            Some(highest) if seq < highest => self.ooo += 1,
            _ => self.highest = Some(seq),
        }
        let transit = arrived_us as i64 - i64::from(sent_us);
        if let Some(last) = self.last_transit {
            let d = (transit - last).unsigned_abs() as f64;
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.last_transit = Some(transit);
    }

    /// Sent but not (yet) received, judged by the highest seq seen.
    pub fn lost(&self) -> u32 {
        self.highest.map_or(0, |highest| (highest + 1).saturating_sub(self.packets))
    }

    pub fn jitter_us(&self) -> u32 {
        self.jitter.round() as u32
    }

    pub fn report(&self, last: bool) -> Report {
        Report { bytes: self.bytes, packets: self.packets, lost: self.lost(), ooo: self.ooo, jitter_us: self.jitter_us(), highest: self.highest, last }
    }
}

/// Loss in percent: of `sent` when the sender said how many, else of what the receiver
/// expected from the highest seq it saw.
pub fn loss_pct(report: &Report, sent: Option<u32>) -> Option<f64> {
    let expected = sent.unwrap_or(report.packets + report.lost);
    (expected > 0).then(|| round1(f64::from(expected.saturating_sub(report.packets)) * 100.0 / f64::from(expected)))
}

pub fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

pub fn kbps(bytes: u64, over: Duration) -> f64 {
    if over.is_zero() { 0.0 } else { round1(bytes as f64 * 8.0 / 1000.0 / over.as_secs_f64()) }
}

/// Lateness a paced sender may make up for.
const CATCH_UP: Duration = Duration::from_millis(50);

/// Spaces datagrams out so they leave at no more than `rate` kbit/s.
#[derive(Debug)]
pub struct Pace {
    kbps: f64,
    next: Instant,
}

impl Pace {
    pub fn new(kbps: f64, now: Instant) -> Self {
        Self { kbps: kbps.max(1.0), next: now }
    }

    pub fn set_rate(&mut self, kbps: f64) {
        self.kbps = kbps.max(1.0);
    }

    /// When the next datagram may leave.
    pub fn next(&self) -> Instant {
        self.next
    }

    /// When a datagram of `bytes` may leave, and books its time.
    pub fn book(&mut self, bytes: usize, now: Instant) -> Instant {
        // A sender woken late catches up a little; longer idle time is not saved up into a burst.
        let at = self.next.max(now.checked_sub(CATCH_UP).unwrap_or(now));
        self.next = at + Duration::from_secs_f64(bytes as f64 * 8.0 / (self.kbps * 1000.0));
        at
    }
}

/// The sending rate of a paced test. A chosen rate stays; otherwise it climbs by `step` until the
/// link loses more than it does at any rate, or a queue builds up. Each time the rate drops and
/// the step shrinks, so it closes in on what the link carries.
#[derive(Debug)]
pub struct RateControl {
    pub kbps: f64,
    min: f64,
    max: f64,
    fixed: bool,
    step: f64,
    /// The highest rate that arrived whole since it last lost.
    good: f64,
    /// Where it first settled.
    settled: Option<f64>,
    /// While a queue drains: the most that arrived, which is what the link carries.
    draining: Option<f64>,
    /// The most that arrived lately, averaged: what the link can carry.
    carries: f64,
    /// The loss of the last intervals.
    losses: VecDeque<f64>,
    /// What arrived in the last `ARRIVED_INTERVALS`.
    arrived: VecDeque<f64>,
    /// Intervals without a report since the last one.
    silent: u32,
    before_silence: Option<f64>,
    /// The fewest seconds of data on the way so far: the link's own delay, not a queue.
    delay: f64,
}

/// The first step, while nothing was lost yet; each loss shrinks it to a third, down to `STEP_MIN`.
const STEP_START: f64 = 1.5;
const STEP_MIN: f64 = 1.04;
/// Loss above this means the rate is too high; below it the link's own loss is no reason to stop.
const LOSS_HIGH: f64 = 0.08;
/// The link's own loss is the median of this many intervals, but at most `LOSS_RADIO`: more is
/// always a rate too high. Loss counts as high above `LOSS_RISE` times that.
const LOSS_INTERVALS: usize = 10;
const LOSS_RADIO: f64 = 0.2;
const LOSS_RISE: f64 = 1.3;
/// What arrives is averaged over this many intervals: reports lag, so one alone is uneven.
const ARRIVED_INTERVALS: usize = 4;
/// Lost up to `LOSS_HOLD` at a rate that mostly arrives (`ARRIVES`): ease off a little, do not cut.
const LOSS_HOLD: f64 = 0.15;
const ARRIVES: f64 = 0.88;
const EASE: f64 = 0.96;
/// How much of an old peak still counts after each interval.
const CARRIES_FADE: f64 = 0.99;
/// More seconds of data on the way than `QUEUED_MAX` is a queue. The rate drops to `DRAIN` of
/// what the link carries until only `QUEUED_OK` is left.
const QUEUED_MAX: f64 = 1.0;
const QUEUED_OK: f64 = 0.5;
const DRAIN: f64 = 0.6;
/// How far what the link carries is corrected down in each interval of draining.
const DRAIN_FOLLOWS: f64 = 0.3;
/// More than this is never taken for the link's own delay.
const DELAY_MAX: f64 = 2.0;
/// Without a report the rate drops to this share: the reports need room on the channel too.
const NO_REPORT: f64 = 0.7;
/// Settled at this share, leaving a little room for other traffic.
const HEADROOM: f64 = 0.95;
const FLOOR: f64 = 0.5;

impl RateControl {
    pub fn new(start: f64, min: f64, max: f64, fixed: bool) -> Self {
        Self { kbps: start.clamp(min, max), min, max, fixed, step: STEP_START, good: min, settled: None, draining: None, carries: 0.0, losses: VecDeque::new(), arrived: VecDeque::new(), silent: 0, before_silence: None, delay: DELAY_MAX }
    }

    /// An interval without any report from the receiver.
    pub fn on_silence(&mut self) -> f64 {
        if !self.fixed {
            self.silent += 1;
            self.before_silence.get_or_insert(self.kbps);
            self.kbps = (self.kbps * NO_REPORT).max(self.carries * FLOOR).max(self.min).min(self.kbps);
        }
        self.kbps
    }

    /// One interval: `sent` and `delivered` kbit/s, the loss (0..1) the receiver saw and how
    /// many kbit are still on their way.
    pub fn on_interval(&mut self, sent: f64, delivered: f64, loss: f64, on_the_way: f64) -> f64 {
        if self.fixed {
            return self.kbps;
        }
        // The reports are back: from the rate before, they say whether it was too high.
        self.kbps = self.before_silence.take().unwrap_or(self.kbps);
        let high = LOSS_HIGH.max(self.own_loss() * LOSS_RISE);
        self.losses.push_back(loss);
        if self.losses.len() > LOSS_INTERVALS {
            self.losses.pop_front();
        }
        // After silent intervals a report shows what arrived in all of them.
        let intervals = std::mem::take(&mut self.silent) + 1;
        let delivered = delivered / f64::from(intervals);
        for _ in 0..intervals.min(ARRIVED_INTERVALS as u32) {
            self.arrived.push_back(delivered);
        }
        while self.arrived.len() > ARRIVED_INTERVALS {
            self.arrived.pop_front();
        }
        let sum = self.arrived.iter().sum::<f64>();
        let average = sum / self.arrived.len() as f64;
        self.carries = (self.carries * CARRIES_FADE).max(sum / ARRIVED_INTERVALS as f64);
        // By the average: in one interval a short stall looks like a slow link with a long queue.
        let waiting = on_the_way / average.max(1.0);
        self.delay = self.delay.min(waiting);
        let queued = waiting - self.delay;
        if queued > QUEUED_MAX || self.draining.is_some_and(|_| queued > QUEUED_OK) {
            if self.draining.is_none() {
                self.step = (1.0 + (self.step - 1.0) / 3.0).max(STEP_MIN);
                self.good = self.min;
            }
            // A link that slows down meanwhile is followed: its queue would not empty otherwise.
            let carries = self.draining.map_or(average, |carries| carries + (average - carries).min(0.0) * DRAIN_FOLLOWS).max(delivered);
            self.draining = Some(carries);
            self.kbps = carries * DRAIN;
        } else if let Some(carries) = self.draining.take() {
            self.kbps = carries * HEADROOM;
            self.settled.get_or_insert(self.kbps);
        } else if loss > high && loss <= LOSS_HOLD && self.arrived.len() == ARRIVED_INTERVALS && average >= sent * ARRIVES {
            self.kbps *= EASE;
            self.settled.get_or_insert(self.kbps);
            self.step = (1.0 + (self.step - 1.0) / 3.0).max(STEP_MIN);
        } else if loss > high {
            let at = self.good.max(delivered).max(average) * HEADROOM;
            let floor = self.settled.get_or_insert(at.clamp(self.min, self.max)).min(self.carries) * FLOOR;
            self.kbps = at.min(self.kbps).max(floor);
            self.step = (1.0 + (self.step - 1.0) / 3.0).max(STEP_MIN);
            self.good = self.min;
        } else if delivered >= sent * 0.7 {
            // Reports lag a little behind a climbing rate: most of it arriving is enough.
            self.good = self.good.max(self.kbps);
            self.kbps *= self.step;
        }
        self.kbps = self.kbps.clamp(self.min, self.max);
        self.kbps
    }

    /// What the link loses at any rate.
    fn own_loss(&self) -> f64 {
        let mut losses: Vec<f64> = self.losses.iter().copied().collect();
        losses.sort_by(f64::total_cmp);
        losses.get(losses.len().saturating_sub(1) / 2).map_or(0.0, |loss| loss.min(LOSS_RADIO))
    }

    /// Lost at some rate: it found the link's capacity.
    pub fn settled(&self) -> bool {
        self.settled.is_some()
    }
}

/// The throughput the link sustains: the mean of the last 60 % of the per-second samples,
/// after the sender found its rate.
pub fn steady(samples: &[f64]) -> Option<f64> {
    let tail = &samples[samples.len() * 2 / 5..];
    (!tail.is_empty()).then(|| round1(tail.iter().sum::<f64>() / tail.len() as f64))
}

/// The one test a node takes part in at a time, and how often one may start.
#[derive(Debug, Default)]
pub struct Gate {
    running: Option<u32>,
    last_start: Option<Instant>,
    last_end: Option<Instant>,
}

/// Since the last test started.
pub const EVERY: Duration = Duration::from_secs(30);
/// Since the last test ended.
pub const REST: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Busy,
    /// Whole seconds to wait.
    Wait(u64),
}

impl Gate {
    /// Takes the slot for test `id`. Returns what to give back with [`Gate::undo`] if the test
    /// never ran.
    pub fn begin(&mut self, id: u32, now: Instant) -> Result<Option<Instant>, Refusal> {
        if self.running.is_some() {
            return Err(Refusal::Busy);
        }
        let ready = [self.last_start.map(|at| at + EVERY), self.last_end.map(|at| at + REST)].into_iter().flatten().max();
        if let Some(ready) = ready.filter(|ready| *ready > now) {
            return Err(Refusal::Wait((ready - now).as_secs_f64().ceil() as u64));
        }
        self.running = Some(id);
        Ok(self.last_start.replace(now))
    }

    /// The test `id` ended (ran, failed or was stopped).
    pub fn end(&mut self, id: u32, now: Instant) {
        if self.running == Some(id) {
            self.running = None;
            self.last_end = Some(now);
        }
    }

    /// Test `id` was refused before it sent anything: it does not count.
    pub fn undo(&mut self, id: u32, previous: Option<Instant>) {
        if self.running == Some(id) {
            self.running = None;
            self.last_start = previous;
        }
    }

    pub fn running(&self) -> Option<u32> {
        self.running
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_reordering_duplicates_and_jitter_are_counted() {
        let mut receiver = Receiver::default();
        // 0, 1, 3, 2 (late), 3 again (duplicate), 6: 4 and 5 lost.
        for (seq, sent, arrived) in [(0, 0, 1000), (1, 1000, 2000), (3, 3000, 4000), (2, 2000, 4500), (3, 3000, 4600), (6, 6000, 7000)] {
            receiver.on_data(seq, sent, arrived, 100);
        }
        let report = receiver.report(false);
        assert_eq!((report.packets, report.bytes, report.ooo, receiver.duplicates, report.lost, report.highest), (5, 500, 1, 1, 2, Some(6)));
        assert_eq!(loss_pct(&report, None), Some(28.6), "2 of 7 expected");
        assert_eq!(loss_pct(&report, Some(10)), Some(50.0), "the sender's count wins: tail loss too");
        assert_eq!(loss_pct(&Report::default(), None), None);
        // Transit 1000 for all but seq 2 (2500): two jumps of 1500 µs.
        let expected: f64 = (1500.0 / 16.0) + (1500.0 - 1500.0 / 16.0) / 16.0;
        assert_eq!(receiver.jitter_us(), expected.round() as u32);
    }

    #[test]
    fn a_constant_delay_is_no_jitter_whatever_the_clocks() {
        let mut receiver = Receiver::default();
        for seq in 0..50u32 {
            // The sender's clock is far ahead of ours; the delay never changes.
            receiver.on_data(seq, 4_000_000_000 + seq * 10_000 - 3_999_000_000, u64::from(seq) * 10_000 + 5_000_000, 700);
        }
        assert_eq!((receiver.jitter_us(), receiver.lost(), receiver.ooo), (0, 0, 0));
    }

    #[test]
    fn pacing_spaces_datagrams_at_the_rate_without_saving_up_idle_time() {
        let start = Instant::now();
        let mut pace = Pace::new(80.0, start);
        // 1000 bytes at 80 kbit/s: 100 ms each.
        assert_eq!(pace.book(1000, start), start);
        assert_eq!(pace.book(1000, start), start + Duration::from_millis(100));
        assert_eq!(pace.book(1000, start), start + Duration::from_millis(200));
        let late = start + Duration::from_secs(5);
        // After idling, at most 50 ms are made up: one datagram now, the next 50 ms later.
        let caught_up = late - Duration::from_millis(50);
        assert_eq!(pace.book(1000, late), caught_up, "no burst after idling");
        assert_eq!(pace.book(1000, late), caught_up + Duration::from_millis(100));
        pace.set_rate(160.0);
        assert_eq!(pace.book(1000, late), caught_up + Duration::from_millis(200));
        assert_eq!(pace.next(), caught_up + Duration::from_millis(250));
    }

    #[test]
    fn the_rate_climbs_fast_then_settles_below_the_loss_and_follows_the_link() {
        let close = |a: f64, b: f64| (a - b).abs() < 0.01;
        let mut rate = RateControl::new(100.0, 8.0, 1000.0, false);
        assert_eq!(rate.on_interval(100.0, 99.0, 0.0, 0.0), 150.0);
        assert_eq!(rate.on_interval(150.0, 110.0, 0.05, 0.0), 225.0, "a lagging report and the link's own loss still count as arriving");
        // The link is full: 160 arrives of 225, 18 % lost. Just below what arrived; smaller steps now.
        assert!(close(rate.on_interval(225.0, 160.0, 0.18, 0.0), 152.0));
        assert!(rate.settled());
        assert!(close(rate.on_interval(152.0, 152.0, 0.0, 0.0), 177.33));
        // Lost again: below the last rate that arrived whole.
        assert!(close(rate.on_interval(177.33, 150.0, 0.15, 0.0), 144.4));
        assert!(close(rate.on_interval(144.4, 144.0, 0.0, 0.0), 152.42), "a smaller step again");
        for _ in 0..10 {
            rate.on_interval(100.0, 10.0, 0.9, 0.0);
        }
        assert!((60.0..=76.0).contains(&rate.kbps), "a bad spell takes about half of the rate: {}", rate.kbps);
        for _ in 0..200 {
            rate.on_interval(100.0, 10.0, 0.9, 0.0);
        }
        assert!(rate.kbps < 20.0, "a link that stays bad is followed down: {}", rate.kbps);
        let mut capped = RateControl::new(900.0, 8.0, 1000.0, false);
        assert_eq!(capped.on_interval(900.0, 900.0, 0.0, 0.0), 1000.0);
        let mut fixed = RateControl::new(64.0, 8.0, 1000.0, true);
        assert_eq!(fixed.on_interval(64.0, 10.0, 0.5, 0.0), 64.0, "a chosen rate is kept");
        assert_eq!(RateControl::new(5.0, 8.0, 1000.0, false).kbps, 8.0);
    }

    #[test]
    fn a_link_that_slows_down_while_its_queue_drains_is_followed() {
        let mut rate = RateControl::new(1000.0, 8.0, 4800.0, false);
        let mut queue = 0.0;
        for interval in 0..60 {
            let link = if interval < 6 { 1000.0 } else { 300.0 };
            let sent = rate.kbps;
            let through = (queue + sent).min(link);
            queue += sent - through;
            rate.on_interval(sent, through, 0.0, queue);
        }
        assert!(queue < 300.0 && rate.kbps < 400.0, "{queue:.0} kbit waiting at {:.0} kbit/s", rate.kbps);
    }

    #[test]
    fn a_link_with_its_own_loss_keeps_most_of_its_speed() {
        // 500 kbit/s, 15 % lost at any rate, and a second in which nothing gets through.
        let mut rate = RateControl::new(300.0, 8.0, 1000.0, false);
        let mut arrived = 0.0;
        for interval in 0..40 {
            let sent = rate.kbps;
            if (10..12).contains(&interval) {
                rate.on_silence();
                continue;
            }
            let delivered = (sent * 0.85).min(500.0);
            arrived += delivered / 40.0;
            rate.on_interval(sent, delivered, 1.0 - delivered / sent, 0.0);
        }
        assert!(arrived > 300.0, "{arrived:.0} kbit/s arrived");
    }

    #[test]
    fn the_rate_stays_near_what_an_uneven_link_carries() {
        // 1200 kbit/s, a few percent lost at any rate, and reports that lag, so an interval
        // shows half of what arrived or the rest of the one before.
        for seed in 1..=20u32 {
            let mut rate = RateControl::new(1200.0, 8.0, 4800.0, false);
            let mut random = seed;
            let mut next = || {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                f64::from(random >> 16) / 65536.0
            };
            let (mut late, mut arrived, mut lost) = (0.0, 0.0, 0.0);
            for _ in 0..40 {
                let sent = rate.kbps;
                let through = sent.min(1200.0) * (1.0 - 0.12 * next() * next());
                let hidden = if next() < 0.25 { through * 0.5 } else { 0.0 };
                let delivered = late + through - hidden;
                late = hidden;
                (arrived, lost) = (arrived + through / 40.0, lost + (sent - through) / 40.0);
                rate.on_interval(sent, delivered, 1.0 - through / sent, 0.0);
            }
            assert!(arrived > 960.0, "seed {seed}: {arrived:.0} of 1200 kbit/s arrived");
            assert!(lost < arrived * 0.12, "seed {seed}: {lost:.0} kbit/s lost beside {arrived:.0}");
        }
    }

    #[test]
    fn reports_that_arrive_bunched_do_not_look_like_a_faster_link() {
        // 500 kbit/s that loses what is above it; reports go missing for up to 1.5 s, and the next
        // one shows all that arrived since.
        for seed in 1..=20u32 {
            let mut rate = RateControl::new(400.0, 8.0, 4800.0, false);
            let mut random = seed;
            let mut next = || {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                f64::from(random >> 16) / 65536.0
            };
            let (mut unseen, mut unseen_lost, mut missing) = (0.0, 0.0, 0);
            let (mut sent_late, mut through_late) = (0.0, 0.0);
            for interval in 0..40 {
                let sent = rate.kbps;
                let through = sent.min(500.0) * 0.97;
                (unseen, unseen_lost) = (unseen + through, unseen_lost + sent - through);
                if interval >= 10 {
                    (sent_late, through_late) = (sent_late + sent, through_late + through);
                }
                if missing == 0 && next() < 0.3 {
                    missing = 1 + (next() * 3.0) as u32;
                }
                if missing > 0 {
                    missing -= 1;
                    rate.on_silence();
                } else {
                    rate.on_interval(sent, unseen, unseen_lost / (unseen + unseen_lost), 0.0);
                    (unseen, unseen_lost) = (0.0, 0.0);
                }
            }
            let loss = 1.0 - through_late / sent_late;
            assert!(loss < 0.15, "seed {seed}: {:.0} % lost, rate {:.0}", loss * 100.0, rate.kbps);
            assert!(through_late / 30.0 > 330.0, "seed {seed}: {:.0} of 500 kbit/s used", through_late / 30.0);
        }
    }

    #[test]
    fn a_full_queue_and_missing_reports_slow_the_sender() {
        // A 300 kbit/s link that queues instead of losing.
        let mut rate = RateControl::new(200.0, 8.0, 4800.0, false);
        let (mut queued, mut longest, mut arrived) = (0.0f64, 0.0f64, 0.0);
        for _ in 0..60 {
            let sent = rate.kbps;
            let delivered = (queued / 0.5 + sent).min(300.0);
            queued += (sent - delivered) * 0.5;
            longest = longest.max(queued / 300.0);
            arrived += delivered / 60.0;
            rate.on_interval(sent, delivered, 0.0, queued);
        }
        assert!(arrived > 240.0, "{arrived:.0} of 300 kbit/s used");
        assert!(longest < 3.0, "queued up to {longest:.1} s");
        let before = rate.kbps;
        rate.on_silence();
        assert!(rate.on_silence() < before / 2.0 + 1.0);
        let mut fixed = RateControl::new(64.0, 8.0, 1000.0, true);
        assert_eq!(fixed.on_silence(), 64.0);
    }

    /// The share of `capacity` a test uses on a link that queues, whose reports are `lag` intervals
    /// old, with one interval in which nothing arrives.
    fn used(capacity: f64, lag: usize, stall: Option<usize>) -> f64 {
        let mut rate = RateControl::new(300.0, 8.0, 4800.0, false);
        let (mut sent, mut through) = (0.0, vec![0.0f64; lag + 1]);
        for interval in 0..80 {
            let kbps = rate.kbps;
            sent += kbps * 0.5;
            let arrived = through.last().unwrap() + if stall == Some(interval) { 0.0 } else { capacity * 0.5 };
            through.push(arrived.min(sent));
            let known = |back: usize| through[through.len() - 1 - back];
            let delivered = (known(lag) - known(lag + 1).min(known(lag))) * 2.0;
            if delivered > 0.0 {
                rate.on_interval(kbps, delivered, 0.0, sent - known(lag));
            } else {
                rate.on_silence();
            }
        }
        (through[through.len() - 1] - through[through.len() - 41]) / (capacity * 20.0)
    }

    #[test]
    fn a_short_stall_or_slow_reports_do_not_look_like_a_slow_link() {
        for capacity in [40.0, 150.0, 500.0, 1200.0] {
            for (lag, stall) in [(0, None), (0, Some(45)), (1, Some(45)), (2, None), (2, Some(45))] {
                let share = used(capacity, lag, stall);
                assert!(share > 0.75, "{capacity} kbit/s, reports {lag} late, stall {stall:?}: {share:.2} used");
            }
        }
    }

    #[test]
    fn a_start_above_the_link_comes_back_up_to_it() {
        // 1200 into a 300 kbit/s link; the first report lags, so only 120 seemed to arrive.
        let mut rate = RateControl::new(1200.0, 8.0, 4800.0, false);
        assert!(rate.on_interval(1200.0, 120.0, 0.7, 0.0) < 120.0);
        let mut seconds = 0.0;
        while rate.kbps < 280.0 {
            let sent = rate.kbps;
            rate.on_interval(sent, sent.min(300.0), if sent > 300.0 { 1.0 - 300.0 / sent } else { 0.0 }, 0.0);
            seconds += 0.5;
        }
        assert!(seconds <= 3.0, "back to the link's rate in {seconds} s");
    }

    #[test]
    fn the_steady_rate_leaves_out_the_climb() {
        assert_eq!(steady(&[]), None);
        assert_eq!(steady(&[50.0]), Some(50.0));
        // Ten seconds: the first four climb, the last six hold.
        assert_eq!(steady(&[200.0, 400.0, 800.0, 1200.0, 1300.0, 1350.0, 1300.0, 1350.0, 1300.0, 1350.0]), Some(1325.0));
        assert_eq!(steady(&[100.0, 200.0, 300.0, 400.0, 500.0]), Some(400.0), "five seconds: the last three");
    }

    #[test]
    fn one_test_at_a_time_and_not_too_often() {
        let start = Instant::now();
        let mut gate = Gate::default();
        let previous = gate.begin(1, start).unwrap();
        assert_eq!(gate.begin(2, start), Err(Refusal::Busy));
        // Refused by the other node: as if it never started.
        gate.undo(1, previous);
        assert!(gate.begin(3, start + Duration::from_secs(1)).is_ok());
        gate.end(3, start + Duration::from_secs(12));
        // 30 s from the last start, 10 s from the last end: whichever is later.
        assert_eq!(gate.begin(4, start + Duration::from_secs(13)), Err(Refusal::Wait(18)));
        assert_eq!(gate.begin(4, start + Duration::from_secs(30) + Duration::from_millis(500)), Err(Refusal::Wait(1)));
        assert!(gate.begin(4, start + Duration::from_secs(31)).is_ok());
        gate.end(4, start + Duration::from_secs(70));
        assert_eq!(gate.begin(5, start + Duration::from_secs(75)), Err(Refusal::Wait(5)), "a long test rests after its end");
        gate.end(99, start + Duration::from_secs(76));
        assert_eq!(gate.running(), None);
    }
}
