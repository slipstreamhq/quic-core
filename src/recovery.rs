//! RFC 9002 loss detection, RTT estimation, RFC 9438 integer CUBIC congestion
//! control, and burst pacing (pure `#![no_std]`, zero floating-point libm).

use alloc::{collections::BTreeMap, vec::Vec};

use crate::{frame::AckFrame, wire::PacketNumberSpace};

/// Initial RTT estimate per RFC 9002 §6.2.2 (`333 ms`).
pub const INITIAL_RTT_US: u64 = 333_000;

/// Timer granularity per RFC 9002 §6.1.2 (`1 ms`).
pub const GRANULARITY_US: u64 = 1_000;

/// Packet reordering threshold per RFC 9002 §6.1.1 (`3` packets).
pub const PACKET_THRESHOLD: u64 = 3;

/// Retransmittable frame metadata tracked per sent QUIC packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentFrame {
    /// `CRYPTO` data chunk at `(space, offset, len)`.
    Crypto {
        /// Encryption level space.
        space: PacketNumberSpace,
        /// Byte offset within that space's CRYPTO stream.
        offset: u64,
        /// Byte length of the chunk.
        len: usize,
    },
    /// `STREAM` data chunk at `(stream_id, offset, len, fin)`.
    Stream {
        /// Stream identifier.
        stream_id: u64,
        /// Byte offset within the stream.
        offset: u64,
        /// Byte length of the chunk.
        len: usize,
        /// Whether this frame carried the `FIN` bit.
        fin: bool,
    },
    /// `HANDSHAKE_DONE` frame (server-only).
    HandshakeDone,
    /// `MAX_DATA` flow-control update.
    MaxData,
    /// `MAX_STREAM_DATA` flow-control update for `stream_id`.
    MaxStreamData(u64),
    /// `MAX_STREAMS` update (`bidi`).
    MaxStreams(bool),
    /// `RESET_STREAM` for `(stream_id, error_code, final_size)`.
    ResetStream {
        /// Stream identifier.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
        /// Final stream size.
        final_size: u64,
    },
    /// `STOP_SENDING` for `(stream_id, error_code)`.
    StopSending {
        /// Stream identifier.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
    },
    /// `PATH_RESPONSE` echoing 8-byte challenge data.
    PathResponse([u8; 8]),
}

/// Record of an in-flight sent QUIC packet tracked for ACK/loss recovery.
#[derive(Debug, Clone)]
pub struct SentPacket {
    /// Packet number.
    pub pn: u64,
    /// Monotonic send timestamp in microseconds.
    pub sent_time_us: u64,
    /// Total wire bytes of the packet.
    pub sent_bytes: usize,
    /// `true` if packet carried at least one ACK-eliciting frame.
    pub ack_eliciting: bool,
    /// `true` if packet counts toward `bytes_in_flight`.
    pub in_flight: bool,
    /// Retransmittable frame records carried in this packet.
    pub frames: Vec<SentFrame>,
}

/// RFC 9002 §5 RTT estimator (microsecond precision).
#[derive(Debug, Clone)]
pub struct RttEstimator {
    /// Latest RTT sample (`us`).
    pub latest_rtt_us: u64,
    /// Smoothed RTT (`us`).
    pub smoothed_rtt_us: u64,
    /// RTT variance (`us`).
    pub rttvar_us: u64,
    /// Minimum observed RTT (`us`).
    pub min_rtt_us: u64,
    /// Whether at least one real RTT sample has been measured.
    pub has_sample: bool,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RttEstimator {
    /// Initializes the RTT estimator with RFC 9002 §6.2.2 defaults.
    pub const fn new() -> Self {
        Self {
            latest_rtt_us: INITIAL_RTT_US,
            smoothed_rtt_us: INITIAL_RTT_US,
            rttvar_us: INITIAL_RTT_US / 2,
            min_rtt_us: u64::MAX,
            has_sample: false,
        }
    }

    /// Incorporates a new RTT sample per RFC 9002 §5.3.
    pub fn update(
        &mut self,
        latest_rtt_us: u64,
        ack_delay_us: u64,
        max_ack_delay_us: u64,
        handshake_confirmed: bool,
    ) {
        self.latest_rtt_us = latest_rtt_us.max(1);
        if !self.has_sample {
            self.min_rtt_us = self.latest_rtt_us;
            self.smoothed_rtt_us = self.latest_rtt_us;
            self.rttvar_us = self.latest_rtt_us / 2;
            self.has_sample = true;
            return;
        }
        self.min_rtt_us = self.min_rtt_us.min(self.latest_rtt_us);
        let mut adjusted = self.latest_rtt_us;
        let clamped_delay = if handshake_confirmed {
            ack_delay_us.min(max_ack_delay_us)
        } else {
            ack_delay_us
        };
        if self.latest_rtt_us >= self.min_rtt_us.saturating_add(clamped_delay) {
            adjusted = self.latest_rtt_us - clamped_delay;
        }
        let rtt_diff = self.smoothed_rtt_us.abs_diff(adjusted);
        self.rttvar_us = (3 * self.rttvar_us + rtt_diff) / 4;
        self.smoothed_rtt_us = (7 * self.smoothed_rtt_us + adjusted) / 8;
    }

    /// Computes base Probe Timeout (`PTO`) in microseconds per RFC 9002 §6.2.1.
    #[inline]
    pub fn pto_us(&self, max_ack_delay_us: u64) -> u64 {
        self.smoothed_rtt_us
            .saturating_add((4 * self.rttvar_us).max(GRANULARITY_US))
            .saturating_add(max_ack_delay_us)
    }

    /// Computes time-threshold loss delay `max(9/8 * max(srtt, latest_rtt), GRANULARITY_US)`.
    #[inline]
    pub fn loss_delay_us(&self) -> u64 {
        let base = self.smoothed_rtt_us.max(self.latest_rtt_us);
        (base.saturating_mul(9) / 8).max(GRANULARITY_US)
    }
}

/// Integer cube root `floor(n^(1/3))` for pure `#![no_std]` CUBIC without libm.
#[inline]
fn icbrt_u128(n: u128) -> u128 {
    if n <= 1 {
        return n;
    }
    let bits = 128 - n.leading_zeros();
    let mut x = 1u128 << bits.div_ceil(3);
    loop {
        let x2 = x.saturating_mul(x);
        let next = (2 * x + n / x2.max(1)) / 3;
        if next >= x {
            break;
        }
        x = next;
    }
    while x.saturating_mul(x).saturating_mul(x) > n {
        x -= 1;
    }
    x
}

/// RFC 9438 integer CUBIC congestion controller (zero floating-point ops).
#[derive(Debug, Clone)]
pub struct CubicController {
    max_datagram_size: usize,
    cwnd: usize,
    ssthresh: usize,
    bytes_in_flight: usize,
    w_max_bytes: usize,
    k_ms: u64,
    epoch_start_us: Option<u64>,
    recovery_start_us: Option<u64>,
    acked_since_inc: usize,
}

impl CubicController {
    /// Creates a CUBIC controller for `max_datagram_size` (typically `1200..=1452`).
    pub fn new(max_datagram_size: usize) -> Self {
        let mds = max_datagram_size.max(1200);
        let initial_window = (10 * mds).max(14_720);
        Self {
            max_datagram_size: mds,
            cwnd: initial_window,
            ssthresh: usize::MAX,
            bytes_in_flight: 0,
            w_max_bytes: initial_window,
            k_ms: 0,
            epoch_start_us: None,
            recovery_start_us: None,
            acked_since_inc: 0,
        }
    }

    /// Current congestion window in bytes.
    #[inline]
    pub const fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// Current bytes in flight.
    #[inline]
    pub const fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    /// Maximum bytes allowed to be sent right now (`cwnd - bytes_in_flight`).
    #[inline]
    pub const fn available_window(&self) -> usize {
        self.cwnd.saturating_sub(self.bytes_in_flight)
    }

    /// Accounts for an in-flight packet transmission.
    #[inline]
    pub fn on_packet_sent(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    /// Removes `bytes` from `bytes_in_flight` (on loss or space discard).
    #[inline]
    pub fn on_bytes_removed(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
    }

    /// Handles a newly acknowledged packet per RFC 9438 §4.
    pub fn on_packet_acked(&mut self, sent_time_us: u64, bytes: usize, now_us: u64, srtt_us: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        if self.recovery_start_us.is_some_and(|rs| sent_time_us <= rs) {
            return;
        }
        // Slow start.
        if self.cwnd < self.ssthresh {
            self.cwnd = self.cwnd.saturating_add(bytes);
            return;
        }

        // Congestion avoidance: CUBIC W_cubic(t + RTT) vs Reno-friendly W_est.
        let epoch_start = *self.epoch_start_us.get_or_insert_with(|| {
            if self.cwnd < self.w_max_bytes {
                // K = cbrt((w_max - cwnd) / (C * MSS)) in milliseconds (C = 0.4 = 2/5).
                let diff_segs = (self.w_max_bytes - self.cwnd) as u128;
                // Scaled by 1000^3 for milliseconds: cbrt(diff_segs * 5 * 10^9 / (2 * MSS)).
                let num =
                    diff_segs.saturating_mul(5_000_000_000) / (2 * self.max_datagram_size as u128);
                self.k_ms = icbrt_u128(num) as u64;
            } else {
                self.k_ms = 0;
            }
            now_us
        });

        let t_ms = now_us.saturating_sub(epoch_start) / 1_000;
        let rtt_ms = (srtt_us / 1_000).max(1);
        let t_plus_rtt_ms = t_ms.saturating_add(rtt_ms);
        let dt_ms = t_plus_rtt_ms.abs_diff(self.k_ms) as u128;
        // delta_bytes = C * MSS * (dt_ms / 1000)^3 = (2 * MSS * dt_ms^3) / (5 * 10^9).
        let dt3 = dt_ms.saturating_mul(dt_ms).saturating_mul(dt_ms);
        let delta_bytes = (2u128
            .saturating_mul(self.max_datagram_size as u128)
            .saturating_mul(dt3)
            / 5_000_000_000) as usize;
        let w_cubic = if t_plus_rtt_ms >= self.k_ms {
            self.w_max_bytes.saturating_add(delta_bytes)
        } else {
            self.w_max_bytes.saturating_sub(delta_bytes)
        };

        // Reno-friendly additive increase floor: +1 MSS per cwnd acked.
        self.acked_since_inc = self.acked_since_inc.saturating_add(bytes);
        let mut target = self.cwnd;
        if self.acked_since_inc >= self.cwnd {
            self.acked_since_inc -= self.cwnd;
            target = target.saturating_add(self.max_datagram_size);
        }
        if w_cubic > self.cwnd {
            let inc = ((w_cubic - self.cwnd) * bytes) / self.cwnd.max(1);
            target = target.max(self.cwnd.saturating_add(inc.max(1)));
        }
        self.cwnd = target.min(16 * 1024 * 1024);
    }

    /// Triggers multiplicative decrease (`beta = 0.7`, RFC 9438 §4.6) once per RTT.
    pub fn on_congestion_event(&mut self, sent_time_us: u64, now_us: u64) {
        if self.recovery_start_us.is_some_and(|rs| sent_time_us <= rs) {
            return;
        }
        self.recovery_start_us = Some(now_us);
        self.epoch_start_us = None;
        self.acked_since_inc = 0;
        self.w_max_bytes = self.cwnd;
        let min_win = 2 * self.max_datagram_size;
        self.cwnd = ((self.cwnd * 7) / 10).max(min_win);
        self.ssthresh = self.cwnd;
    }

    /// Resets congestion window to minimum window on persistent congestion (RFC 9002 §7.6).
    pub fn on_persistent_congestion(&mut self) {
        let min_win = 2 * self.max_datagram_size;
        self.cwnd = min_win;
        self.ssthresh = min_win;
        self.epoch_start_us = None;
        self.recovery_start_us = None;
    }
}

/// Token-bucket packet pacer smoothing CUBIC bursts over an RTT.
#[derive(Debug, Clone)]
pub struct Pacer {
    burst_bytes: usize,
    tokens: usize,
    last_refill_us: u64,
}

impl Pacer {
    /// Creates a pacer allowing bursts up to `32 * max_datagram_size` (bounded by `cwnd`).
    pub const fn new(max_datagram_size: usize, now_us: u64) -> Self {
        let burst = 32 * max_datagram_size;
        Self {
            burst_bytes: burst,
            tokens: burst,
            last_refill_us: now_us,
        }
    }

    /// Refills tokens based on elapsed time and current `(cwnd, srtt_us)`.
    pub fn refill(&mut self, now_us: u64, cwnd: usize, srtt_us: u64) {
        let elapsed = now_us.saturating_sub(self.last_refill_us);
        if elapsed == 0 {
            return;
        }
        self.last_refill_us = now_us;
        // Pace at 1.25x cwnd / srtt (supports sub-50 us KVM/LAN RTTs cleanly).
        let rtt = srtt_us.max(10);
        let rate_num = (cwnd as u128)
            .saturating_mul(5)
            .saturating_mul(elapsed as u128);
        let added = (rate_num / (4 * rtt as u128)).min(self.burst_bytes as u128) as usize;
        self.tokens = self.tokens.saturating_add(added).min(self.burst_bytes);
    }

    /// Returns `true` if `bytes` can be transmitted immediately.
    #[inline]
    pub fn can_send(&mut self, now_us: u64, bytes: usize, cwnd: usize, srtt_us: u64) -> bool {
        self.refill(now_us, cwnd, srtt_us);
        self.tokens >= bytes.min(self.burst_bytes)
    }

    /// Deducts `bytes` upon packet transmission.
    #[inline]
    pub fn on_sent(&mut self, bytes: usize) {
        self.tokens = self.tokens.saturating_sub(bytes);
    }

    /// Earliest timestamp when at least `bytes` tokens will be available.
    pub fn next_send_time_us(&self, bytes: usize, cwnd: usize, srtt_us: u64) -> Option<u64> {
        let need = bytes.min(self.burst_bytes).saturating_sub(self.tokens);
        if need == 0 {
            return None;
        }
        let rtt = srtt_us.max(10);
        let wait = ((need as u128) * 4 * (rtt as u128))
            .div_ceil((cwnd as u128).saturating_mul(5).max(1)) as u64;
        Some(self.last_refill_us.saturating_add(wait.max(1)))
    }
}

/// Outcome of processing a received `ACK` frame.
#[derive(Debug, Default)]
pub struct AckOutcome {
    /// Frames from newly acknowledged packets (for freeing retransmit buffers).
    pub acked_frames: Vec<SentFrame>,
    /// Frames from packets declared lost (must be queued for retransmission).
    pub lost_frames: Vec<SentFrame>,
}

/// Action required when the RFC 9002 loss detection timer fires.
#[derive(Debug)]
pub enum RecoveryTimeoutAction {
    /// No action needed (timer was not due).
    None,
    /// Packets crossed the time-threshold loss deadline and must be retransmitted.
    RetransmitLost(Vec<SentFrame>),
    /// Probe Timeout (PTO) fired for `space`; send 1-2 probe packets.
    PtoProbe(PacketNumberSpace),
}

/// Per-connection RFC 9002 loss detector + CUBIC congestion controller + pacer.
#[derive(Debug)]
pub struct RecoveryState {
    /// RTT estimator.
    pub rtt: RttEstimator,
    /// CUBIC congestion controller.
    pub cc: CubicController,
    /// Burst pacer.
    pub pacer: Pacer,
    sent: [BTreeMap<u64, SentPacket>; 3],
    largest_acked: [Option<u64>; 3],
    loss_time_us: [Option<u64>; 3],
    time_of_last_ack_eliciting_us: [Option<u64>; 3],
    ack_eliciting_in_flight: [usize; 3],
    pto_count: u32,
}

impl RecoveryState {
    /// Initializes recovery state for a connection.
    pub fn new(max_datagram_size: usize, now_us: u64) -> Self {
        Self {
            rtt: RttEstimator::new(),
            cc: CubicController::new(max_datagram_size),
            pacer: Pacer::new(max_datagram_size, now_us),
            sent: [BTreeMap::new(), BTreeMap::new(), BTreeMap::new()],
            largest_acked: [None; 3],
            loss_time_us: [None; 3],
            time_of_last_ack_eliciting_us: [None; 3],
            ack_eliciting_in_flight: [0; 3],
            pto_count: 0,
        }
    }

    /// Records a newly transmitted packet in `space`.
    pub fn on_packet_sent(&mut self, space: PacketNumberSpace, pkt: SentPacket) {
        let idx = space.index();
        if pkt.in_flight {
            self.cc.on_packet_sent(pkt.sent_bytes);
            self.pacer.on_sent(pkt.sent_bytes);
            if pkt.ack_eliciting {
                self.time_of_last_ack_eliciting_us[idx] = Some(pkt.sent_time_us);
                self.ack_eliciting_in_flight[idx] += 1;
            }
        }
        self.sent[idx].insert(pkt.pn, pkt);
    }

    /// Discards all recovery state for `space` when its keys are dropped (RFC 9002 §6.2.2).
    pub fn discard_space(&mut self, space: PacketNumberSpace) {
        let idx = space.index();
        for pkt in self.sent[idx].values() {
            if pkt.in_flight {
                self.cc.on_bytes_removed(pkt.sent_bytes);
            }
        }
        self.sent[idx].clear();
        self.loss_time_us[idx] = None;
        self.time_of_last_ack_eliciting_us[idx] = None;
        self.ack_eliciting_in_flight[idx] = 0;
        self.pto_count = 0;
    }

    /// Processes an incoming `ACK` frame in `space` and returns acked/lost frames.
    pub fn on_ack_received(
        &mut self,
        space: PacketNumberSpace,
        ack: &AckFrame,
        now_us: u64,
        ack_delay_exponent: u64,
        max_ack_delay_us: u64,
        handshake_confirmed: bool,
    ) -> AckOutcome {
        let idx = space.index();
        let mut outcome = AckOutcome::default();

        let prev_largest = self.largest_acked[idx];
        self.largest_acked[idx] = Some(match prev_largest {
            Some(prev) => prev.max(ack.largest_acked),
            None => ack.largest_acked,
        });

        let mut newly_acked = Vec::new();
        for range in &ack.ranges {
            let keys: Vec<u64> = self.sent[idx]
                .range(range.start..=range.end)
                .map(|(&pn, _)| pn)
                .collect();
            for pn in keys {
                if let Some(pkt) = self.sent[idx].remove(&pn) {
                    newly_acked.push(pkt);
                }
            }
        }

        if newly_acked.is_empty() {
            return outcome;
        }

        // Update RTT if `largest_acked` was newly acknowledged and at least one
        // newly acknowledged packet was ACK-eliciting (RFC 9002 §5.1).
        let any_ack_eliciting = newly_acked.iter().any(|p| p.ack_eliciting);
        if any_ack_eliciting
            && let Some(largest_pkt) = newly_acked.iter().find(|p| p.pn == ack.largest_acked)
        {
            let latest_rtt = now_us.saturating_sub(largest_pkt.sent_time_us);
            let ack_delay_us = if space == PacketNumberSpace::ApplicationData {
                ack.ack_delay_raw
                    .saturating_mul(1u64 << ack_delay_exponent.min(20))
            } else {
                0
            };
            self.rtt.update(
                latest_rtt,
                ack_delay_us,
                max_ack_delay_us,
                handshake_confirmed,
            );
        }

        let srtt = self.rtt.smoothed_rtt_us;
        for pkt in newly_acked {
            if pkt.in_flight {
                self.cc
                    .on_packet_acked(pkt.sent_time_us, pkt.sent_bytes, now_us, srtt);
                if pkt.ack_eliciting {
                    self.ack_eliciting_in_flight[idx] =
                        self.ack_eliciting_in_flight[idx].saturating_sub(1);
                }
            }
            outcome.acked_frames.extend(pkt.frames);
        }

        // Reset PTO backoff once peer acknowledges progress.
        self.pto_count = 0;

        // Detect packet/time-threshold losses.
        outcome.lost_frames = self.detect_lost_packets(space, now_us);
        outcome
    }

    fn detect_lost_packets(&mut self, space: PacketNumberSpace, now_us: u64) -> Vec<SentFrame> {
        let idx = space.index();
        let Some(largest_acked) = self.largest_acked[idx] else {
            return Vec::new();
        };
        let loss_delay = self.rtt.loss_delay_us();
        let lost_send_time = now_us.saturating_sub(loss_delay);

        self.loss_time_us[idx] = None;
        let mut lost_pns = Vec::new();
        for (&pn, pkt) in &self.sent[idx] {
            if pn > largest_acked {
                break;
            }
            if pkt.sent_time_us <= lost_send_time
                || largest_acked >= pn.saturating_add(PACKET_THRESHOLD)
            {
                lost_pns.push(pn);
            } else {
                let deadline = pkt.sent_time_us.saturating_add(loss_delay);
                self.loss_time_us[idx] = Some(match self.loss_time_us[idx] {
                    Some(prev) => prev.min(deadline),
                    None => deadline,
                });
            }
        }

        let mut lost_frames = Vec::new();
        let mut largest_lost_sent_time = None;
        for pn in lost_pns {
            if let Some(pkt) = self.sent[idx].remove(&pn) {
                if pkt.in_flight {
                    self.cc.on_bytes_removed(pkt.sent_bytes);
                    if pkt.ack_eliciting {
                        self.ack_eliciting_in_flight[idx] =
                            self.ack_eliciting_in_flight[idx].saturating_sub(1);
                    }
                    largest_lost_sent_time = Some(pkt.sent_time_us);
                }
                lost_frames.extend(pkt.frames);
            }
        }
        if let Some(sent_time) = largest_lost_sent_time {
            self.cc.on_congestion_event(sent_time, now_us);
        }
        lost_frames
    }

    /// Computes the next RFC 9002 loss-detection or PTO timer deadline (`us`).
    pub fn next_timer_us(
        &self,
        now_us: u64,
        max_ack_delay_us: u64,
        handshake_confirmed: bool,
        anti_amplification_blocked: bool,
        has_handshake_keys: bool,
        has_initial_keys: bool,
    ) -> Option<u64> {
        // 1. Earliest time-threshold loss deadline across all spaces.
        if let Some(earliest_loss) = self.loss_time_us.iter().copied().flatten().min() {
            return Some(earliest_loss);
        }

        if anti_amplification_blocked {
            return None;
        }

        // 2. PTO timer across active spaces with ACK-eliciting packets in flight
        //    (or client awaiting handshake keys).
        let base_pto = self
            .rtt
            .smoothed_rtt_us
            .saturating_add((4 * self.rtt.rttvar_us).max(GRANULARITY_US));
        let shift = self.pto_count.min(8);
        let mut earliest_pto: Option<u64> = None;

        for space in PacketNumberSpace::ALL {
            let idx = space.index();
            if self.ack_eliciting_in_flight[idx] == 0 {
                continue;
            }
            if space == PacketNumberSpace::ApplicationData && !handshake_confirmed {
                continue;
            }
            let mut pto = base_pto;
            if space == PacketNumberSpace::ApplicationData {
                pto = pto.saturating_add(max_ack_delay_us);
            }
            pto = pto.saturating_mul(1u64 << shift);
            if let Some(t) = self.time_of_last_ack_eliciting_us[idx] {
                let deadline = t.saturating_add(pto);
                earliest_pto = Some(match earliest_pto {
                    Some(prev) => prev.min(deadline),
                    None => deadline,
                });
            }
        }

        // If handshake isn't confirmed and we still have Initial/Handshake keys
        // but nothing ack-eliciting is in flight (e.g., lost response), arm PTO.
        if earliest_pto.is_none()
            && !handshake_confirmed
            && (has_initial_keys || has_handshake_keys)
            && self.sent.iter().any(|m| !m.is_empty())
        {
            let pto = base_pto.saturating_mul(1u64 << shift);
            earliest_pto = Some(now_us.saturating_add(pto));
        }
        earliest_pto
    }

    /// Handles an expired RFC 9002 timer at `now_us`.
    pub fn on_timeout(
        &mut self,
        now_us: u64,
        handshake_confirmed: bool,
        has_initial_keys: bool,
        has_handshake_keys: bool,
    ) -> RecoveryTimeoutAction {
        // Check time-threshold loss first.
        let mut earliest_space: Option<(PacketNumberSpace, u64)> = None;
        for space in PacketNumberSpace::ALL {
            if let Some(t) = self.loss_time_us[space.index()]
                && t <= now_us
                && earliest_space.is_none_or(|(_, prev)| t < prev)
            {
                earliest_space = Some((space, t));
            }
        }
        if let Some((space, _)) = earliest_space {
            let lost = self.detect_lost_packets(space, now_us);
            return RecoveryTimeoutAction::RetransmitLost(lost);
        }

        // Otherwise PTO fired.
        self.pto_count = self.pto_count.saturating_add(1);
        if self.pto_count >= 6 {
            self.cc.on_persistent_congestion();
        }
        for space in PacketNumberSpace::ALL {
            let idx = space.index();
            if self.ack_eliciting_in_flight[idx] > 0 {
                if space == PacketNumberSpace::ApplicationData && !handshake_confirmed {
                    continue;
                }
                return RecoveryTimeoutAction::PtoProbe(space);
            }
        }
        if !handshake_confirmed {
            if has_handshake_keys {
                return RecoveryTimeoutAction::PtoProbe(PacketNumberSpace::Handshake);
            }
            if has_initial_keys {
                return RecoveryTimeoutAction::PtoProbe(PacketNumberSpace::Initial);
            }
        }
        RecoveryTimeoutAction::None
    }

    /// Returns `true` if `space` currently has unacknowledged sent packets.
    #[inline]
    pub fn has_unacked(&self, space: PacketNumberSpace) -> bool {
        !self.sent[space.index()].is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cubic_integer_math_slow_start_and_multiplicative_decrease() {
        assert_eq!(icbrt_u128(0), 0);
        assert_eq!(icbrt_u128(1), 1);
        assert_eq!(icbrt_u128(27), 3);
        assert_eq!(icbrt_u128(1_000_000_000), 1_000);

        let mut cc = CubicController::new(1200);
        let init = cc.cwnd();
        cc.on_packet_sent(1200);
        cc.on_packet_acked(1_000, 1200, 20_000, 19_000);
        assert_eq!(cc.cwnd(), init + 1200);

        cc.on_congestion_event(20_000, 30_000);
        assert!(cc.cwnd() < init);
        let reduced = cc.cwnd();
        // Subsequent packet in same recovery epoch does not re-reduce cwnd.
        cc.on_congestion_event(19_000, 31_000);
        assert_eq!(cc.cwnd(), reduced);
    }
}
