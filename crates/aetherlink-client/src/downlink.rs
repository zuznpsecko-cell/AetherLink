//! Sending half of a terminated TCP flow: tunnel bytes on their way to the app.
//!
//! The pump ends the app's TCP connection itself, so nobody else can repeat a
//! segment the app never got or hold back bytes its window has no room for.
//! [`Downlink`] does both the way RFC 9293 and RFC 6298 describe it. It knows
//! neither the TUN nor the clock: the pump passes in the app's ACKs, the time
//! and a function that writes one segment.

use std::time::{Duration, Instant};

use bytes::{Buf, BytesMut};

/// Wait for an ACK before the first segment is repeated; doubles up to 8 s.
/// The app runs on this very machine, so a second without an ACK means loss.
const RTO: Duration = Duration::from_secs(1);

/// Repeats without any answer after which the app's socket counts as gone
/// (a bit over a minute).
const MAX_TRIES: u32 = 10;

/// An app on this machine confirms a segment sooner than this.
const ACK_SOON: Duration = Duration::from_millis(1);

/// A queue this long means that bytes wait for the app: at most one receive
/// window (unscaled, so 64 KiB) is on its way to it.
pub(crate) const LONG_QUEUE: usize = 64 * 1024;

/// A quota this large is as good as none: what is on its way never gets there.
/// More would not do, limits are compared modulo 2^32.
const AMPLE: usize = 1 << 30;

/// One segment to write. ACK is always set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment<'a> {
    pub(crate) seq: u32,
    pub(crate) psh: bool,
    pub(crate) fin: bool,
    pub(crate) payload: &'a [u8],
}

/// Our FIN, the end of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fin {
    /// The relay is still sending.
    No,
    /// Goes out once every byte before it has.
    Queued,
    Sent,
    Acked,
}

/// Sender state of one flow.
#[derive(Debug)]
pub(crate) struct Downlink {
    /// First byte the app has not confirmed (`SND.UNA`).
    una: u32,
    /// Largest payload of one segment.
    mss: usize,
    /// Receive window the app offered last.
    window: usize,
    /// The bytes from `una` on; the first `sent` of them have been written.
    queue: BytesMut,
    sent: usize,
    fin: Fin,
    /// Duplicate ACKs in a row: the third one means a lost segment.
    dup_acks: u8,
    /// Everything before this number may be lost: keep repeating up to it.
    recover: Option<u32>,
    /// When to repeat a segment or to probe a closed window.
    deadline: Option<Instant>,
    /// One segment on its way, the number after it and when it was written.
    /// Once it is confirmed, the next one written takes its place.
    timed: Option<(u32, Instant)>,
    /// Repeats and probes since the app last answered.
    tries: u32,
    /// The TUN refused a segment; the timer tries again.
    blocked: bool,
    /// Sequence number of the first byte of the stream.
    start: u32,
    /// The shortest the queue has been since the last [`Self::next_limit`].
    low: usize,
    /// How many bytes of the stream the server may send in all, as it was
    /// told last (`None`: as many as it can), and how far that is ahead of
    /// what the app has confirmed.
    limit: Option<u32>,
    quota: usize,
    /// ACK number and window for our segments once the flow itself is gone.
    pub(crate) last_ack: (u32, u16),
}

impl Downlink {
    /// `iss` is the sequence number of our SYN-ACK, `window` the app's from
    /// its SYN.
    pub(crate) fn new(iss: u32, mss: usize, window: u16) -> Self {
        Self {
            una: iss.wrapping_add(1),
            mss,
            window: usize::from(window),
            queue: BytesMut::new(),
            sent: 0,
            fin: Fin::No,
            dup_acks: 0,
            recover: None,
            deadline: None,
            timed: None,
            tries: 0,
            blocked: false,
            start: iss.wrapping_add(1),
            low: 0,
            limit: None,
            quota: 0,
            last_ack: (0, 0),
        }
    }

    /// Next sequence number (`SND.NXT`).
    pub(crate) fn next_seq(&self) -> u32 {
        self.una
            .wrapping_add(self.sent as u32)
            .wrapping_add(u32::from(self.fin == Fin::Sent))
    }

    /// Bytes the app has not confirmed yet.
    pub(crate) fn queued(&self) -> usize {
        self.queue.len()
    }

    /// How many bytes of the stream the server may send in all, if there is
    /// something new to tell it. Called at regular intervals.
    ///
    /// What waited all the time since the last call is what the app is behind;
    /// a burst that it took in between is not. An app more than `share` behind
    /// may have `share` waiting from now on. If it has read everything and the
    /// server has used up most of its limit, the limit is what slows the
    /// download down (a long line, a lot to upload), so the quota doubles.
    pub(crate) fn next_limit(&mut self, share: usize) -> Option<u32> {
        let behind = std::mem::replace(&mut self.low, self.queue.len());
        let confirmed = self.una.wrapping_sub(self.start);
        if behind > share {
            self.quota = share;
        } else {
            let received = confirmed.wrapping_add(self.queue.len() as u32);
            let left = self.limit?.wrapping_sub(received) as i32;
            if behind <= LONG_QUEUE && left < (self.quota / 2) as i32 {
                self.quota = (2 * self.quota).min(AMPLE);
            }
            self.quota = self.quota.max(share);
        }
        let limit = confirmed.wrapping_add(self.quota as u32);
        let change = |told: u32| (limit.wrapping_sub(told) as i32).unsigned_abs() as usize;
        if self.limit.is_some_and(|told| change(told) < self.quota / 4) {
            return None;
        }
        self.limit = Some(limit);
        self.limit
    }

    /// Nothing left to deliver.
    pub(crate) fn is_done(&self) -> bool {
        self.queue.is_empty() && matches!(self.fin, Fin::No | Fin::Acked)
    }

    /// Does [`Self::on_timer`] have anything to do?
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.blocked || self.deadline.is_some_and(|at| now >= at)
    }

    /// Do bytes wait for room that an ACK is about to make? Then the pump
    /// thread looks for that ACK at once: were it to sleep, short as it is,
    /// the download would get one window per sleep.
    ///
    /// An app further away (a phone on this machine's Wi-Fi hotspot) answers
    /// later than [`ACK_SOON`], and waiting awake for it would be a waste.
    pub(crate) fn expects_room(&self, now: Instant) -> bool {
        self.sent < self.queue.len()
            && self
                .timed
                .is_some_and(|(_, at)| now.duration_since(at) < ACK_SOON)
    }

    /// Queue bytes from the tunnel.
    pub(crate) fn push(&mut self, payload: &[u8]) {
        self.queue.extend_from_slice(payload);
    }

    /// The relay is done: FIN after the last queued byte.
    pub(crate) fn finish(&mut self) {
        if self.fin == Fin::No {
            self.fin = Fin::Queued;
        }
    }

    /// Write what the app's window has room for. `false`: the TUN refused a
    /// segment; it and the rest stay queued.
    pub(crate) fn send(
        &mut self,
        now: Instant,
        write: &mut dyn FnMut(Segment<'_>) -> bool,
    ) -> bool {
        self.blocked = false;
        while self.sent < self.queue.len() {
            let rest = &self.queue[self.sent..];
            let room = self.window.saturating_sub(self.sent);
            let mut len = rest.len().min(self.mss);
            if len > room {
                // Cut a segment to the window only while nothing else is on
                // its way; otherwise the next ACK brings more room.
                if room == 0 || self.sent > 0 {
                    break;
                }
                len = room;
            }
            // PSH ends every burst, not only the queue: Windows may hold
            // bytes back while it waits for one.
            let next_len = (rest.len() - len).min(self.mss);
            if !write(Segment {
                seq: self.una.wrapping_add(self.sent as u32),
                psh: next_len == 0 || next_len > room - len,
                fin: false,
                payload: &rest[..len],
            }) {
                self.blocked = true;
                return false;
            }
            self.sent += len;
            self.timed
                .get_or_insert((self.una.wrapping_add(self.sent as u32), now));
        }
        if self.fin == Fin::Queued && self.sent == self.queue.len() && self.window > self.sent {
            if !write(Segment {
                seq: self.next_seq(),
                psh: false,
                fin: true,
                payload: &[],
            }) {
                self.blocked = true;
                return false;
            }
            self.fin = Fin::Sent;
        }
        if self.is_done() {
            self.deadline = None;
            self.tries = 0;
        } else {
            self.deadline.get_or_insert(now + RTO);
        }
        true
    }

    /// Take an ACK and the window from the app. `bare`: the segment carried
    /// neither payload nor FIN.
    pub(crate) fn on_ack(
        &mut self,
        ack: u32,
        window: u16,
        bare: bool,
        now: Instant,
        write: &mut dyn FnMut(Segment<'_>) -> bool,
    ) {
        let window = usize::from(window);
        let acked = ack.wrapping_sub(self.una) as usize;
        if acked > self.sent + usize::from(self.fin == Fin::Sent) {
            return; // older than `una`, or for bytes that were never sent
        }
        self.tries = 0;
        if acked > 0 {
            self.confirm(acked);
            self.dup_acks = 0;
            self.deadline = None;
            // Still short of `recover`: the segment behind this ACK is
            // missing too, so do not wait a timeout for each of them.
            let more_lost = self
                .recover
                .is_some_and(|end| end.wrapping_sub(self.una) as i32 > 0);
            if !more_lost || !self.repeat_first(write) {
                self.recover = None;
            }
        } else if bare && self.sent > 0 && window == self.window {
            self.dup_acks = self.dup_acks.saturating_add(1);
            if self.dup_acks == 3 {
                self.recover = Some(self.next_seq());
                self.repeat_first(write);
            }
        }
        self.window = window;
        self.send(now, write);
    }

    /// Repeat what the app has not confirmed in time, or ask a closed window
    /// whether it has opened. `false`: the app does not answer any more.
    pub(crate) fn on_timer(
        &mut self,
        now: Instant,
        write: &mut dyn FnMut(Segment<'_>) -> bool,
    ) -> bool {
        if self.blocked && !self.send(now, write) {
            return true; // the TUN is still full, the app cannot answer
        }
        if !self.is_due(now) {
            return true;
        }
        if self.tries == MAX_TRIES {
            return false;
        }
        let written = if self.next_seq() == self.una {
            // An empty segment just before the window makes the app repeat its
            // ACK, and with it the window.
            write(Segment {
                seq: self.una.wrapping_sub(1),
                psh: false,
                fin: false,
                payload: &[],
            })
        } else {
            self.recover = Some(self.next_seq());
            self.repeat_first(write)
        };
        if written {
            self.tries += 1;
            self.deadline = Some(now + RTO * (1u32 << self.tries.min(3)));
        } else {
            self.blocked = true;
        }
        true
    }

    /// Drop `acked` sequence numbers from the front.
    fn confirm(&mut self, acked: usize) {
        let bytes = acked.min(self.sent);
        self.una = self.una.wrapping_add(acked as u32);
        self.sent -= bytes;
        self.queue.advance(bytes);
        self.low = self.low.min(self.queue.len());
        if self.queue.is_empty() {
            self.queue = BytesMut::new(); // a long queue leaves a large buffer
        }
        if acked > bytes {
            self.fin = Fin::Acked;
        }
        if self
            .timed
            .is_some_and(|(end, _)| self.una.wrapping_sub(end) as i32 >= 0)
        {
            self.timed = None;
        }
    }

    /// Write the first unconfirmed segment, or the FIN, once more.
    fn repeat_first(&self, write: &mut dyn FnMut(Segment<'_>) -> bool) -> bool {
        let first = &self.queue[..self.sent.min(self.mss)];
        write(Segment {
            seq: self.una,
            psh: !first.is_empty(),
            fin: first.is_empty(),
            payload: first,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISS: u32 = u32::MAX - 2_000; // the numbers wrap within two segments
    const MSS: usize = 1_000;

    /// Sequence number, FIN and length of every segment `act` writes.
    fn written(act: impl FnOnce(&mut dyn FnMut(Segment<'_>) -> bool)) -> Vec<(u32, bool, usize)> {
        let mut out = Vec::new();
        act(&mut |seg: Segment<'_>| {
            out.push((seg.seq, seg.fin, seg.payload.len()));
            true
        });
        out
    }

    fn seq(offset: u32) -> u32 {
        ISS.wrapping_add(1).wrapping_add(offset)
    }

    /// A flow with `len` bytes queued and one `window` of them sent.
    fn link(len: usize, window: u16, now: Instant) -> Downlink {
        let mut link = Downlink::new(ISS, MSS, window);
        link.push(&vec![7; len]);
        written(|w| {
            link.send(now, w);
        });
        link
    }

    #[test]
    fn a_segment_is_cut_to_the_window_only_when_nothing_is_on_its_way() {
        let now = Instant::now();
        let mut link = Downlink::new(ISS, MSS, 2_500);
        link.push(&[7; 4_000]);
        let first = written(|w| {
            link.send(now, w);
        });
        assert_eq!(first, [(seq(0), false, 1_000), (seq(1_000), false, 1_000)]);
        let next = written(|w| link.on_ack(seq(2_000), 300, true, now, w));
        assert_eq!(next, [(seq(2_000), false, 300)]);
    }

    #[test]
    fn a_third_duplicate_ack_repeats_the_lost_segment() {
        let now = Instant::now();
        let mut link = link(5_000, 60_000, now);
        for _ in 0..2 {
            assert!(written(|w| link.on_ack(seq(0), 60_000, true, now, w)).is_empty());
        }
        let repeated = written(|w| link.on_ack(seq(0), 60_000, true, now, w));
        assert_eq!(repeated, [(seq(0), false, 1_000)]);
        // The ACK that follows shows the next hole: no timeout for that one.
        let repeated = written(|w| link.on_ack(seq(3_000), 60_000, true, now, w));
        assert_eq!(repeated, [(seq(3_000), false, 1_000)]);
        assert!(written(|w| link.on_ack(seq(5_000), 60_000, true, now, w)).is_empty());
        assert!(link.is_done());
    }

    #[test]
    fn numbers_outside_the_sent_bytes_are_ignored() {
        let now = Instant::now();
        let mut link = link(5_000, 3_000, now);
        for number in [seq(0).wrapping_sub(1), seq(3_001), 0x4000_0000] {
            assert!(written(|w| link.on_ack(number, 60_000, true, now, w)).is_empty());
        }
        assert_eq!(link.queued(), 5_000);
    }

    #[test]
    fn a_closed_window_is_probed_as_long_as_the_app_answers() {
        let mut now = Instant::now();
        let mut link = link(3_000, 1_000, now);
        assert!(written(|w| link.on_ack(seq(1_000), 0, true, now, w)).is_empty());
        for _ in 0..3 * MAX_TRIES {
            now += Duration::from_secs(8);
            let probe = written(|w| assert!(link.on_timer(now, w)));
            assert_eq!(probe, [(seq(999), false, 0)]);
            assert!(written(|w| link.on_ack(seq(1_000), 0, true, now, w)).is_empty());
        }
        let rest = written(|w| link.on_ack(seq(1_000), 60_000, true, now, w));
        assert_eq!(
            rest,
            [(seq(1_000), false, 1_000), (seq(2_000), false, 1_000)]
        );
    }

    #[test]
    fn only_an_app_nearby_is_expected_to_make_room_at_once() {
        let start = Instant::now();
        let mut link = link(10_000, 4_000, start);
        assert!(link.expects_room(start + ACK_SOON / 2));
        assert!(!link.expects_room(start + ACK_SOON));

        // The first segment is confirmed, the next one written gets timed.
        let mut now = start + 5 * ACK_SOON;
        written(|w| link.on_ack(seq(1_000), 4_000, true, now, w));
        assert!(link.expects_room(now));
        // Further writes do not start its time again: that ACK is far away.
        now += 2 * ACK_SOON;
        let next = written(|w| link.on_ack(seq(2_000), 4_000, true, now, w));
        assert_eq!(next, [(seq(5_000), false, 1_000)]);
        assert!(!link.expects_room(now));

        // Room for all the rest: nothing waits for an ACK any more.
        written(|w| link.on_ack(seq(5_000), 60_000, true, now, w));
        assert!(!link.expects_room(now));
    }

    const SHARE: usize = 4 * LONG_QUEUE;

    /// The app reads and confirms `len` bytes.
    fn read(link: &mut Downlink, len: usize) {
        link.sent = link.sent.max(len);
        link.confirm(len);
    }

    #[test]
    fn only_an_app_that_stays_behind_gets_a_limit() {
        let mut link = Downlink::new(ISS, MSS, 60_000);
        // Given: bursts that the app takes in between two looks
        for _ in 0..3 {
            link.push(&vec![7; 3 * SHARE]);
            assert_eq!(link.next_limit(SHARE), None);
            read(&mut link, 3 * SHARE);
        }
        // When: most of one is still there at the next look
        link.push(&vec![7; 3 * SHARE]);
        assert_eq!(link.next_limit(SHARE), None);
        read(&mut link, SHARE);
        // Then: as much as it has read, and its share
        assert_eq!(link.next_limit(SHARE), Some(11 * SHARE as u32));
    }

    #[test]
    fn a_limit_follows_the_app_in_steps_and_across_the_wrap() {
        let mut link = Downlink::new(ISS, MSS, 60_000);
        link.start = link.una.wrapping_add(100); // 4 GiB sent, less 100 bytes
        link.push(&vec![7; 3 * SHARE]);
        link.next_limit(SHARE);
        assert_eq!(link.next_limit(SHARE), Some(SHARE as u32 - 100));
        read(&mut link, SHARE / 8);
        assert_eq!(link.next_limit(SHARE), None, "not worth a frame");
        read(&mut link, SHARE / 8);
        assert_eq!(link.next_limit(SHARE), Some(SHARE as u32 / 4 * 5 - 100));
        // Less room for everybody: the limit goes down.
        let less = SHARE as u32 / 4 * 3 - 100;
        assert_eq!(link.next_limit(SHARE / 2), Some(less));
    }

    #[test]
    fn a_limit_in_the_way_of_the_download_doubles() {
        let mut link = Downlink::new(ISS, MSS, 60_000);
        link.push(&vec![7; 3 * SHARE]);
        link.next_limit(SHARE);
        link.next_limit(SHARE);
        read(&mut link, 3 * SHARE);
        assert_eq!(link.next_limit(SHARE), Some(5 * SHARE as u32));
        // The server has not got there yet: waiting for it changes nothing.
        assert_eq!(link.next_limit(SHARE), None);
        for (len, limit) in [(SHARE, 6), (2 * SHARE, 10)] {
            link.push(&vec![7; len]);
            read(&mut link, len);
            assert_eq!(link.next_limit(SHARE), Some((limit * SHARE) as u32));
        }
        // An app that falls behind again is back to its share.
        link.push(&vec![7; 2 * SHARE]);
        link.next_limit(SHARE);
        assert_eq!(link.next_limit(SHARE), Some(7 * SHARE as u32));
    }

    #[test]
    fn an_app_that_never_answers_is_given_up() {
        let start = Instant::now();
        let mut link = link(1_500, 60_000, start);
        link.finish();
        written(|w| {
            link.send(start, w);
        });
        let mut now = start;
        let mut repeats = 0;
        loop {
            now += Duration::from_millis(50);
            let mut answers = true;
            repeats += written(|w| answers = link.on_timer(now, w)).len();
            if !answers {
                break;
            }
            assert!(now - start < Duration::from_secs(90), "still not given up");
        }
        assert_eq!(repeats, MAX_TRIES as usize);
        assert!(now - start > Duration::from_secs(60), "given up too early");
    }

    #[test]
    fn a_refused_segment_goes_out_with_the_next_try() {
        let now = Instant::now();
        let mut link = Downlink::new(ISS, MSS, 60_000);
        link.push(&[7; 1_500]);
        link.finish();
        let mut room = 1;
        assert!(!link.send(now, &mut |_: Segment<'_>| {
            room -= 1;
            room >= 0
        }));
        assert!(link.is_due(now));
        let rest = written(|w| assert!(link.on_timer(now, w)));
        assert_eq!(rest, [(seq(1_000), false, 500), (seq(1_500), true, 0)]);
        // The FIN counts as one number, and confirming it ends the flow.
        assert!(!link.is_done());
        written(|w| link.on_ack(seq(1_501), 60_000, true, now, w));
        assert!(link.is_done());
        assert!(!link.is_due(now + Duration::from_secs(60)));
    }
}
