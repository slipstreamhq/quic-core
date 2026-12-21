//! Sans-IO RFC 9000 / 9001 / 9002 QUIC v1 connection state machine.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::fmt;

use zeroize::Zeroize as _;

use crate::{
    crypto::{
        AEAD_TAG_LEN, DirectionalPacketKeys, PacketKeyPair, QuicCipherSuite, QuicCryptoProvider,
        build_long_packet, build_short_packet, derive_initial_keys, derive_next_key_update_secret,
    },
    error::{QuicError, TransportErrorCode},
    frame::{
        AckFrame, AckRange, Frame, MAX_ACK_RANGES, crypto_frame_header_len, decode_frame,
        encode_frame, stream_frame_header_len,
    },
    recovery::{RecoveryState, RecoveryTimeoutAction, SentFrame, SentPacket},
    stream::{
        MAX_CRYPTO_BUFFER_BYTES, QuicStream, RecvStreamBuf, SendStreamBuf, is_bidi_stream,
        is_local_stream,
    },
    tls13::{Tls13CertVerifier, Tls13Handshake, Tls13Output, Tls13Signer},
    transport_params::TransportParameters,
    wire::{
        Cid, LongPacketType, MIN_INITIAL_DATAGRAM_LEN, PacketNumberSpace, RawPacketHeader,
        encoded_pn_len, parse_raw_header,
    },
};

/// Default QUIC max UDP datagram payload size emitted by [`QuicConnection`].
pub const DEFAULT_MAX_TX_DATAGRAM: usize = 1280;

/// Configuration shared by [`QuicConnection`] and [`crate::endpoint::QuicEndpoint`].
#[derive(Clone)]
pub struct QuicConfig {
    /// Pluggable crypto provider (hardware or software).
    pub crypto: Arc<dyn QuicCryptoProvider>,
    /// Server-side TLS 1.3 signer + certificate chain (required for server role).
    pub server_signer: Option<Arc<dyn Tls13Signer>>,
    /// Client-side certificate verifier (required for client role).
    pub client_verifier: Option<Arc<dyn Tls13CertVerifier>>,
    /// Supported ALPN protocols in preference order (for example `vec![b"h3".to_vec()]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Local QUIC transport parameters.
    pub transport_params: TransportParameters,
    /// Maximum outbound UDP datagram payload size (`1200..=1472`).
    pub max_tx_datagram: usize,
    /// Optional handshake timeout in microseconds (default `5_000_000` us).
    pub handshake_timeout_us: u64,
}

impl fmt::Debug for QuicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConfig")
            .field("has_server_signer", &self.server_signer.is_some())
            .field("has_client_verifier", &self.client_verifier.is_some())
            .field("alpn_protocols", &self.alpn_protocols)
            .field("max_tx_datagram", &self.max_tx_datagram)
            .finish()
    }
}

impl QuicConfig {
    /// Builds a server configuration with `crypto`, `signer`, and `alpn_protocols`.
    pub fn server(
        crypto: Arc<dyn QuicCryptoProvider>,
        signer: Arc<dyn Tls13Signer>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            crypto,
            server_signer: Some(signer),
            client_verifier: None,
            alpn_protocols,
            transport_params: TransportParameters::default(),
            max_tx_datagram: DEFAULT_MAX_TX_DATAGRAM,
            handshake_timeout_us: 5_000_000,
        }
    }

    /// Builds a client configuration with `crypto`, `verifier`, and `alpn_protocols`.
    pub fn client(
        crypto: Arc<dyn QuicCryptoProvider>,
        verifier: Arc<dyn Tls13CertVerifier>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            crypto,
            server_signer: None,
            client_verifier: Some(verifier),
            alpn_protocols,
            transport_params: TransportParameters::default(),
            max_tx_datagram: DEFAULT_MAX_TX_DATAGRAM,
            handshake_timeout_us: 5_000_000,
        }
    }
}

/// Application-facing events emitted by [`QuicConnection::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicEvent {
    /// TLS 1.3 handshake completed and 1-RTT application streams are open.
    HandshakeComplete {
        /// Negotiated ALPN protocol (if any).
        alpn: Option<Vec<u8>>,
        /// Negotiated TLS 1.3 cipher suite.
        suite: QuicCipherSuite,
    },
    /// Stream `stream_id` has contiguous unread bytes ready via [`QuicConnection::stream_recv`].
    StreamReadable(u64),
    /// Peer sent `FIN` on `stream_id` and all bytes have been received.
    StreamFinished(u64),
    /// Peer reset `stream_id` with `error_code`.
    StreamReset {
        /// Stream identifier.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
    },
    /// Peer sent `STOP_SENDING` on `stream_id` with `error_code`.
    StreamStopSending {
        /// Stream identifier.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
    },
    /// Unreliable RFC 9221 `DATAGRAM` received.
    DatagramReceived(Vec<u8>),
    /// Connection closed by peer or local error/timeout.
    Closed {
        /// `true` for application close (`0x1D`), `false` for transport close (`0x1C`).
        is_app: bool,
        /// Transport or application error code.
        error_code: u64,
        /// UTF-8 reason bytes.
        reason: Vec<u8>,
    },
}

/// Per-space received packet number tracker for duplicate suppression and ACK generation.
#[derive(Debug, Default)]
struct RxSpaceState {
    largest_pn: Option<u64>,
    largest_rx_time_us: u64,
    /// Descending inclusive acknowledged ranges (coalesced, capped to `MAX_ACK_RANGES`).
    ranges: Vec<AckRange>,
    /// Whether an ACK should be transmitted for this space.
    ack_needed: bool,
    /// Number of ACK-eliciting packets received since last ACK sent.
    ack_eliciting_since_ack: u32,
    /// Deadline (`us`) for delayed ACK emission (ApplicationData space).
    ack_deadline_us: Option<u64>,
}

impl RxSpaceState {
    fn is_duplicate(&self, pn: u64) -> bool {
        for r in &self.ranges {
            if pn >= r.start && pn <= r.end {
                return true;
            }
            if pn > r.end {
                return false;
            }
        }
        false
    }

    fn record(&mut self, pn: u64, now_us: u64, ack_eliciting: bool, space: PacketNumberSpace) {
        if self.largest_pn.is_none_or(|l| pn > l) {
            self.largest_pn = Some(pn);
            self.largest_rx_time_us = now_us;
        }
        // Insert `pn` into descending coalesced `ranges`.
        let mut inserted = false;
        for i in 0..self.ranges.len() {
            let r = self.ranges[i];
            if pn >= r.start && pn <= r.end {
                inserted = true;
                break;
            }
            if pn == r.end + 1 {
                self.ranges[i].end = pn;
                inserted = true;
                break;
            }
            if r.start > 0 && pn == r.start - 1 {
                self.ranges[i].start = pn;
                if i + 1 < self.ranges.len() && self.ranges[i + 1].end + 1 == self.ranges[i].start {
                    self.ranges[i].start = self.ranges[i + 1].start;
                    self.ranges.remove(i + 1);
                }
                inserted = true;
                break;
            }
            if pn > r.end {
                self.ranges.insert(i, AckRange { start: pn, end: pn });
                inserted = true;
                break;
            }
        }
        if !inserted {
            self.ranges.push(AckRange { start: pn, end: pn });
        }
        if self.ranges.len() > MAX_ACK_RANGES {
            self.ranges.truncate(MAX_ACK_RANGES);
        }

        if ack_eliciting {
            self.ack_eliciting_since_ack += 1;
            if space != PacketNumberSpace::ApplicationData || self.ack_eliciting_since_ack >= 2 {
                self.ack_needed = true;
                self.ack_deadline_us = None;
            } else if self.ack_deadline_us.is_none() {
                // Delay single 1-RTT ACK slightly (`2 ms`, well below `max_ack_delay`)
                // so responses can piggyback the ACK.
                self.ack_deadline_us = Some(now_us.saturating_add(2_000));
            }
        }
    }

    fn build_ack(
        &self,
        now_us: u64,
        ack_delay_exponent: u64,
        space: PacketNumberSpace,
    ) -> Option<AckFrame> {
        let largest_acked = self.largest_pn?;
        if self.ranges.is_empty() {
            return None;
        }
        let delay_us = if space == PacketNumberSpace::ApplicationData {
            now_us.saturating_sub(self.largest_rx_time_us)
        } else {
            0
        };
        let ack_delay_raw = delay_us >> ack_delay_exponent.min(20);
        Some(AckFrame {
            largest_acked,
            ack_delay_raw,
            ranges: self.ranges.clone(),
            ecn: None,
        })
    }

    fn on_ack_sent(&mut self) {
        self.ack_needed = false;
        self.ack_eliciting_since_ack = 0;
        self.ack_deadline_us = None;
    }
}

/// Compact O(1)-amortized tracker for reaped stream sequence numbers of a
/// single RFC 9000 stream type (`stream_id & 0x03`).
#[derive(Debug, Default)]
struct ReapedSeqTracker {
    /// All sequence numbers strictly below `watermark` have been reaped.
    watermark: u64,
    /// Out-of-order reaped sequence numbers `>= watermark`.
    above: BTreeSet<u64>,
}

impl ReapedSeqTracker {
    fn mark_reaped(&mut self, seq: u64) -> bool {
        if seq < self.watermark || self.above.contains(&seq) {
            return false;
        }
        if seq == self.watermark {
            self.watermark += 1;
            while self.above.remove(&self.watermark) {
                self.watermark += 1;
            }
        } else {
            self.above.insert(seq);
        }
        true
    }

    #[inline]
    fn contains(&self, seq: u64) -> bool {
        seq < self.watermark || self.above.contains(&seq)
    }

    #[inline]
    fn total_reaped(&self) -> u64 {
        self.watermark.saturating_add(self.above.len() as u64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseState {
    Open,
    Closing {
        is_app: bool,
        error_code: u64,
        frame_type: u64,
        until_us: u64,
        sent: bool,
    },
    Draining {
        until_us: u64,
    },
    Closed,
}

/// Sans-IO RFC 9000 / 9001 / 9002 QUIC v1 connection.
pub struct QuicConnection {
    is_server: bool,
    cfg: QuicConfig,
    local_cid: Cid,
    peer_cid: Cid,
    orig_dcid: Cid,
    local_tp: TransportParameters,
    peer_tp: TransportParameters,
    peer_tp_received: bool,

    // Packet protection keys per encryption level.
    initial_keys: Option<PacketKeyPair>,
    handshake_keys: Option<PacketKeyPair>,
    app_keys: Option<PacketKeyPair>,
    // 1-RTT KeyUpdate state (RFC 9001 §6).
    suite: QuicCipherSuite,
    local_key_phase: bool,
    remote_key_phase: bool,
    local_app_secret: [u8; 32],
    remote_app_secret: [u8; 32],
    base_local_app_secret: [u8; 32],
    base_remote_app_secret: [u8; 32],
    prev_remote_1rtt: Option<DirectionalPacketKeys>,

    // TLS 1.3 handshake + per-space CRYPTO buffers.
    tls: Tls13Handshake,
    handshake_complete: bool,
    handshake_confirmed: bool,
    send_handshake_done: bool,
    crypto_rx: [RecvStreamBuf; 3],
    crypto_tx: [SendStreamBuf; 3],

    // Packet numbers, RX ACK state, RFC 9002 recovery.
    next_tx_pn: [u64; 3],
    rx_space: [RxSpaceState; 3],
    recovery: RecoveryState,
    pto_probe_space: Option<PacketNumberSpace>,

    // Anti-amplification tracking (RFC 9000 §8.1).
    address_validated: bool,
    bytes_received_pre_val: u64,
    bytes_sent_pre_val: u64,

    // Multiplexed streams & connection-level flow control.
    streams: BTreeMap<u64, QuicStream>,
    reaped_streams: [ReapedSeqTracker; 4],
    next_local_bidi_id: u64,
    next_local_uni_id: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    conn_send_offset: u64,
    conn_max_send_data: u64,
    conn_recv_offset: u64,
    conn_recv_consumed: u64,
    conn_max_recv_data: u64,
    need_max_data: bool,
    need_max_streams_bidi: bool,
    need_max_streams_uni: bool,
    pending_resets: VecDeque<(u64, u64, u64)>,
    pending_stop_sending: VecDeque<(u64, u64)>,
    pending_path_responses: VecDeque<[u8; 8]>,
    pending_datagrams_tx: VecDeque<Vec<u8>>,
    need_ping: [bool; 3],

    // Lifecycle & events.
    created_at_us: u64,
    last_activity_us: u64,
    close_state: CloseState,
    close_reason: Vec<u8>,
    events: VecDeque<QuicEvent>,
    initial_token: Vec<u8>,
}

impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("is_server", &self.is_server)
            .field("local_cid", &self.local_cid)
            .field("peer_cid", &self.peer_cid)
            .field("handshake_complete", &self.handshake_complete)
            .field("handshake_confirmed", &self.handshake_confirmed)
            .field("streams", &self.streams.len())
            .field("close_state", &self.close_state)
            .finish_non_exhaustive()
    }
}

impl Drop for QuicConnection {
    fn drop(&mut self) {
        self.local_app_secret.zeroize();
        self.remote_app_secret.zeroize();
        self.base_local_app_secret.zeroize();
        self.base_remote_app_secret.zeroize();
    }
}

impl QuicConnection {
    /// Creates a new server-side [`QuicConnection`] upon receiving a client's
    /// first `Initial` packet carrying `(orig_dcid, peer_scid)`.
    pub fn new_server(
        cfg: QuicConfig,
        orig_dcid: Cid,
        local_scid: Cid,
        peer_scid: Cid,
        now_us: u64,
    ) -> Result<Self, QuicError> {
        let signer = cfg.server_signer.clone().ok_or(QuicError::InvalidState(
            "server QuicConfig missing server_signer",
        ))?;
        let mut local_tp = cfg.transport_params.clone();
        local_tp.original_destination_cid = Some(orig_dcid);
        local_tp.initial_source_cid = Some(local_scid);
        let mut reset_tok = [0u8; 16];
        cfg.crypto.fill_random(&mut reset_tok);
        local_tp.stateless_reset_token = Some(reset_tok);
        let tp_bytes = local_tp.encode(true)?;

        let initial_keys = derive_initial_keys(cfg.crypto.as_ref(), orig_dcid, true);
        let tls = Tls13Handshake::new_server(
            Arc::clone(&cfg.crypto),
            signer,
            cfg.alpn_protocols.clone(),
            tp_bytes,
        );
        let max_dgram = cfg.max_tx_datagram.clamp(1200, 1472);
        let conn_max_recv = local_tp.initial_max_data;
        let max_bidi = local_tp.initial_max_streams_bidi;
        let max_uni = local_tp.initial_max_streams_uni;

        Ok(Self {
            is_server: true,
            cfg,
            local_cid: local_scid,
            peer_cid: peer_scid,
            orig_dcid,
            local_tp,
            peer_tp: TransportParameters::default(),
            peer_tp_received: false,
            initial_keys: Some(initial_keys),
            handshake_keys: None,
            app_keys: None,
            suite: QuicCipherSuite::Aes128GcmSha256,
            local_key_phase: false,
            remote_key_phase: false,
            local_app_secret: [0u8; 32],
            remote_app_secret: [0u8; 32],
            base_local_app_secret: [0u8; 32],
            base_remote_app_secret: [0u8; 32],
            prev_remote_1rtt: None,
            tls,
            handshake_complete: false,
            handshake_confirmed: false,
            send_handshake_done: false,
            crypto_rx: [
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
            ],
            crypto_tx: [
                SendStreamBuf::new(),
                SendStreamBuf::new(),
                SendStreamBuf::new(),
            ],
            next_tx_pn: [0; 3],
            rx_space: [
                RxSpaceState::default(),
                RxSpaceState::default(),
                RxSpaceState::default(),
            ],
            recovery: RecoveryState::new(max_dgram, now_us),
            pto_probe_space: None,
            address_validated: false,
            bytes_received_pre_val: 0,
            bytes_sent_pre_val: 0,
            streams: BTreeMap::new(),
            reaped_streams: core::array::from_fn(|_| ReapedSeqTracker::default()),
            next_local_bidi_id: 1,
            next_local_uni_id: 3,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            local_max_streams_bidi: max_bidi,
            local_max_streams_uni: max_uni,
            conn_send_offset: 0,
            conn_max_send_data: 0,
            conn_recv_offset: 0,
            conn_recv_consumed: 0,
            conn_max_recv_data: conn_max_recv,
            need_max_data: false,
            need_max_streams_bidi: false,
            need_max_streams_uni: false,
            pending_resets: VecDeque::new(),
            pending_stop_sending: VecDeque::new(),
            pending_path_responses: VecDeque::new(),
            pending_datagrams_tx: VecDeque::new(),
            need_ping: [false; 3],
            created_at_us: now_us,
            last_activity_us: now_us,
            close_state: CloseState::Open,
            close_reason: Vec::new(),
            events: VecDeque::new(),
            initial_token: Vec::new(),
        })
    }

    /// Creates a new client-side [`QuicConnection`] and immediately queues the
    /// initial TLS 1.3 `ClientHello`.
    pub fn new_client(
        cfg: QuicConfig,
        local_scid: Cid,
        server_name: String,
        now_us: u64,
    ) -> Result<Self, QuicError> {
        let verifier = cfg.client_verifier.clone().ok_or(QuicError::InvalidState(
            "client QuicConfig missing client_verifier",
        ))?;
        let mut odcid_bytes = [0u8; 8];
        cfg.crypto.fill_random(&mut odcid_bytes);
        let orig_dcid = Cid::from_slice(&odcid_bytes)?;

        let mut local_tp = cfg.transport_params.clone();
        local_tp.initial_source_cid = Some(local_scid);
        let tp_bytes = local_tp.encode(false)?;

        let initial_keys = derive_initial_keys(cfg.crypto.as_ref(), orig_dcid, false);
        let mut tls = Tls13Handshake::new_client(
            Arc::clone(&cfg.crypto),
            verifier,
            server_name,
            cfg.alpn_protocols.clone(),
            tp_bytes,
        );
        let start_out = tls.start_client()?;

        let max_dgram = cfg.max_tx_datagram.clamp(1200, 1472);
        let conn_max_recv = local_tp.initial_max_data;
        let max_bidi = local_tp.initial_max_streams_bidi;
        let max_uni = local_tp.initial_max_streams_uni;

        let mut conn = Self {
            is_server: false,
            cfg,
            local_cid: local_scid,
            peer_cid: orig_dcid,
            orig_dcid,
            local_tp,
            peer_tp: TransportParameters::default(),
            peer_tp_received: false,
            initial_keys: Some(initial_keys),
            handshake_keys: None,
            app_keys: None,
            suite: QuicCipherSuite::Aes128GcmSha256,
            local_key_phase: false,
            remote_key_phase: false,
            local_app_secret: [0u8; 32],
            remote_app_secret: [0u8; 32],
            base_local_app_secret: [0u8; 32],
            base_remote_app_secret: [0u8; 32],
            prev_remote_1rtt: None,
            tls,
            handshake_complete: false,
            handshake_confirmed: false,
            send_handshake_done: false,
            crypto_rx: [
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
                RecvStreamBuf::new(MAX_CRYPTO_BUFFER_BYTES),
            ],
            crypto_tx: [
                SendStreamBuf::new(),
                SendStreamBuf::new(),
                SendStreamBuf::new(),
            ],
            next_tx_pn: [0; 3],
            rx_space: [
                RxSpaceState::default(),
                RxSpaceState::default(),
                RxSpaceState::default(),
            ],
            recovery: RecoveryState::new(max_dgram, now_us),
            pto_probe_space: None,
            address_validated: true,
            bytes_received_pre_val: 0,
            bytes_sent_pre_val: 0,
            streams: BTreeMap::new(),
            reaped_streams: core::array::from_fn(|_| ReapedSeqTracker::default()),
            next_local_bidi_id: 0,
            next_local_uni_id: 2,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            local_max_streams_bidi: max_bidi,
            local_max_streams_uni: max_uni,
            conn_send_offset: 0,
            conn_max_send_data: 0,
            conn_recv_offset: 0,
            conn_recv_consumed: 0,
            conn_max_recv_data: conn_max_recv,
            need_max_data: false,
            need_max_streams_bidi: false,
            need_max_streams_uni: false,
            pending_resets: VecDeque::new(),
            pending_stop_sending: VecDeque::new(),
            pending_path_responses: VecDeque::new(),
            pending_datagrams_tx: VecDeque::new(),
            need_ping: [false; 3],
            created_at_us: now_us,
            last_activity_us: now_us,
            close_state: CloseState::Open,
            close_reason: Vec::new(),
            events: VecDeque::new(),
            initial_token: Vec::new(),
        };
        conn.apply_tls_output(start_out)?;
        Ok(conn)
    }

    /// Local Connection ID assigned to this connection.
    #[inline]
    pub const fn local_cid(&self) -> Cid {
        self.local_cid
    }

    /// Peer's active Connection ID.
    #[inline]
    pub const fn peer_cid(&self) -> Cid {
        self.peer_cid
    }

    /// Client's original Destination Connection ID.
    #[inline]
    pub const fn orig_dcid(&self) -> Cid {
        self.orig_dcid
    }

    /// Returns `true` once the TLS 1.3 handshake is complete.
    #[inline]
    pub const fn is_established(&self) -> bool {
        self.handshake_complete
    }

    /// Returns `true` once the connection is fully closed and safe to reap.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        matches!(self.close_state, CloseState::Closed)
    }

    /// Returns `true` if the connection is closing, draining, or closed.
    #[inline]
    pub const fn is_closing_or_closed(&self) -> bool {
        !matches!(self.close_state, CloseState::Open)
    }

    /// Negotiated ALPN protocol (if available).
    #[inline]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.tls.negotiated_alpn()
    }

    /// Negotiated TLS 1.3 cipher suite.
    #[inline]
    pub const fn cipher_suite(&self) -> QuicCipherSuite {
        self.suite
    }

    /// Current smoothed RTT estimate in microseconds.
    #[inline]
    pub const fn smoothed_rtt_us(&self) -> u64 {
        self.recovery.rtt.smoothed_rtt_us
    }

    /// Current CUBIC congestion window in bytes.
    #[inline]
    pub const fn cwnd(&self) -> usize {
        self.recovery.cc.cwnd()
    }

    /// Number of currently active (non-reaped) QUIC streams on this connection.
    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Pops the next application-facing [`QuicEvent`].
    #[inline]
    pub fn poll_event(&mut self) -> Option<QuicEvent> {
        self.events.pop_front()
    }

    /// Opens the next locally-initiated bidirectional stream (`0, 4, 8, ...`
    /// for client; `1, 5, 9, ...` for server).
    pub fn open_bidi_stream(&mut self) -> Result<u64, QuicError> {
        if !self.handshake_complete || self.is_closing_or_closed() {
            return Err(QuicError::InvalidState("connection not established"));
        }
        let seq = self.next_local_bidi_id >> 2;
        if seq >= self.peer_max_streams_bidi {
            return Err(QuicError::LimitExceeded("peer max_streams_bidi reached"));
        }
        let id = self.next_local_bidi_id;
        self.next_local_bidi_id += 4;
        self.streams.insert(
            id,
            QuicStream::new(
                id,
                self.peer_tp.initial_max_stream_data_bidi_remote,
                self.local_tp.initial_max_stream_data_bidi_local,
            ),
        );
        Ok(id)
    }

    /// Opens the next locally-initiated unidirectional stream (`2, 6, 10, ...`
    /// for client; `3, 7, 11, ...` for server).
    pub fn open_uni_stream(&mut self) -> Result<u64, QuicError> {
        if !self.handshake_complete || self.is_closing_or_closed() {
            return Err(QuicError::InvalidState("connection not established"));
        }
        let seq = self.next_local_uni_id >> 2;
        if seq >= self.peer_max_streams_uni {
            return Err(QuicError::LimitExceeded("peer max_streams_uni reached"));
        }
        let id = self.next_local_uni_id;
        self.next_local_uni_id += 4;
        self.streams.insert(
            id,
            QuicStream::new(id, self.peer_tp.initial_max_stream_data_uni, 0),
        );
        Ok(id)
    }

    /// Queues plaintext bytes (and optional `FIN`) on stream `stream_id`.
    pub fn stream_send(
        &mut self,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, QuicError> {
        if self.is_closing_or_closed() {
            return Err(QuicError::InvalidState("connection closing"));
        }
        if !is_bidi_stream(stream_id) && !is_local_stream(stream_id, self.is_server) {
            return Err(QuicError::InvalidState(
                "cannot send on peer unidirectional stream",
            ));
        }
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or(QuicError::InvalidState("unknown stream_id"))?;
        stream.send.write(data, fin)
    }

    /// Reads ordered application bytes from `stream_id`, returning `(bytes_read, fin)`.
    pub fn stream_recv(
        &mut self,
        stream_id: u64,
        dst: &mut [u8],
    ) -> Result<(usize, bool), QuicError> {
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or(QuicError::InvalidState("unknown stream_id"))?;
        let (n, fin) = stream.read(dst);
        if n > 0 {
            self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(n as u64);
            let remaining = self
                .conn_max_recv_data
                .saturating_sub(self.conn_recv_consumed);
            if remaining <= self.local_tp.initial_max_data / 2 {
                self.conn_max_recv_data = self
                    .conn_recv_consumed
                    .saturating_add(self.local_tp.initial_max_data);
                self.need_max_data = true;
            }
        }
        if fin {
            self.maybe_reap_stream(stream_id);
        }
        Ok((n, fin))
    }

    fn maybe_reap_stream(&mut self, stream_id: u64) {
        let is_local = is_local_stream(stream_id, self.is_server);
        let is_bidi = is_bidi_stream(stream_id);
        let ready = match self.streams.get(&stream_id) {
            Some(s) => {
                if is_bidi {
                    s.recv.is_finished() && s.send.is_fully_acked()
                } else if is_local {
                    s.send.is_fully_acked()
                } else {
                    s.recv.is_finished()
                }
            }
            None => false,
        };
        if !ready {
            return;
        }
        self.streams.remove(&stream_id);
        let slot = (stream_id & 0x03) as usize;
        let seq = stream_id >> 2;
        if self.reaped_streams[slot].mark_reaped(seq) && !is_local {
            let closed = self.reaped_streams[slot].total_reaped();
            if is_bidi {
                let init = self.local_tp.initial_max_streams_bidi;
                let target = closed.saturating_add(init);
                if target
                    >= self
                        .local_max_streams_bidi
                        .saturating_add((init / 4).max(1))
                {
                    self.local_max_streams_bidi = target;
                    self.need_max_streams_bidi = true;
                }
            } else {
                let init = self.local_tp.initial_max_streams_uni;
                let target = closed.saturating_add(init);
                if target >= self.local_max_streams_uni.saturating_add((init / 4).max(1)) {
                    self.local_max_streams_uni = target;
                    self.need_max_streams_uni = true;
                }
            }
        }
    }

    /// Resets the send side of `stream_id` with `error_code`.
    pub fn stream_reset(&mut self, stream_id: u64, error_code: u64) -> Result<(), QuicError> {
        let stream = self
            .streams
            .get(&stream_id)
            .ok_or(QuicError::InvalidState("unknown stream_id"))?;
        self.pending_resets
            .push_back((stream_id, error_code, stream.send.sent_offset()));
        Ok(())
    }

    /// Requests the peer stop sending on `stream_id`.
    pub fn stream_stop_sending(&mut self, stream_id: u64, error_code: u64) {
        self.pending_stop_sending.push_back((stream_id, error_code));
    }

    /// Queues an unreliable RFC 9221 `DATAGRAM` frame for transmission.
    pub fn send_datagram(&mut self, data: Vec<u8>) -> Result<(), QuicError> {
        if self.peer_tp.max_datagram_frame_size == 0
            || data.len() as u64 > self.peer_tp.max_datagram_frame_size
        {
            return Err(QuicError::LimitExceeded(
                "peer does not accept datagram size",
            ));
        }
        self.pending_datagrams_tx.push_back(data);
        Ok(())
    }

    /// Initiates an RFC 9001 §6 1-RTT KeyUpdate on the local send path.
    pub fn initiate_key_update(&mut self) -> Result<(), QuicError> {
        if !self.handshake_confirmed {
            return Err(QuicError::InvalidState(
                "cannot key-update before handshake confirmed",
            ));
        }
        self.rotate_1rtt_keys();
        Ok(())
    }

    /// Initiates graceful `CONNECTION_CLOSE` transmission and transitions to
    /// the RFC 9000 §10.2 closing period (`3 * PTO`).
    pub fn close(&mut self, is_app: bool, error_code: u64, reason: &[u8], now_us: u64) {
        if self.is_closing_or_closed() {
            return;
        }
        let pto = self
            .recovery
            .rtt
            .pto_us(self.peer_tp.max_ack_delay_ms * 1_000);
        self.close_reason.clear();
        let take = reason.len().min(128);
        self.close_reason.extend_from_slice(&reason[..take]);
        self.close_state = CloseState::Closing {
            is_app,
            error_code,
            frame_type: 0,
            until_us: now_us.saturating_add(pto.saturating_mul(3).max(50_000)),
            sent: false,
        };
    }

    fn close_with_transport_error(&mut self, code: TransportErrorCode, reason: &str, now_us: u64) {
        self.close(false, code.code(), reason.as_bytes(), now_us);
        self.events.push_back(QuicEvent::Closed {
            is_app: false,
            error_code: code.code(),
            reason: reason.as_bytes().to_vec(),
        });
    }

    fn rotate_1rtt_keys(&mut self) {
        let next_local =
            derive_next_key_update_secret(self.cfg.crypto.as_ref(), &self.local_app_secret);
        let next_remote =
            derive_next_key_update_secret(self.cfg.crypto.as_ref(), &self.remote_app_secret);
        let new_tx = DirectionalPacketKeys::from_updated_secret(
            self.cfg.crypto.as_ref(),
            self.suite,
            &next_local,
            &self.base_local_app_secret,
        );
        let new_rx = DirectionalPacketKeys::from_updated_secret(
            self.cfg.crypto.as_ref(),
            self.suite,
            &next_remote,
            &self.base_remote_app_secret,
        );
        if let Some(old_pair) = self.app_keys.replace(PacketKeyPair {
            tx: new_tx,
            rx: new_rx,
        }) {
            self.prev_remote_1rtt = Some(old_pair.rx);
        }
        self.local_app_secret = next_local;
        self.remote_app_secret = next_remote;
        self.local_key_phase = !self.local_key_phase;
        self.remote_key_phase = !self.remote_key_phase;
    }

    // -----------------------------------------------------------------------
    // Inbound datagram processing (coalesced packets)
    // -----------------------------------------------------------------------

    /// Feeds one raw UDP datagram (potentially carrying multiple coalesced QUIC
    /// packets) into this connection.
    pub fn recv_datagram(&mut self, now_us: u64, datagram: &mut [u8]) -> Result<(), QuicError> {
        if matches!(self.close_state, CloseState::Closed) {
            return Ok(());
        }
        let dgram_len = datagram.len();
        if self.is_server && !self.address_validated {
            self.bytes_received_pre_val =
                self.bytes_received_pre_val.saturating_add(dgram_len as u64);
        }

        let mut off = 0usize;
        while off < datagram.len() {
            let slice = &mut datagram[off..];
            let hdr = match parse_raw_header(slice, self.local_cid.len()) {
                Ok(h) => h,
                Err(QuicError::UnexpectedEof) | Err(QuicError::UnsupportedVersion(_)) => break,
                Err(e) => return Err(e),
            };

            match hdr {
                RawPacketHeader::Long(lh) => {
                    let pkt_len = lh.total_len;
                    let ty = lh.ty;
                    let dcid = lh.dcid;
                    let scid = lh.scid;
                    let pn_off = lh.pn_offset;
                    let token = lh.token.to_vec();
                    let pkt_slice = &mut slice[..pkt_len];

                    match ty {
                        LongPacketType::Initial => {
                            if self.is_server && off == 0 && dgram_len < MIN_INITIAL_DATAGRAM_LEN {
                                // RFC 9000 §14.1: discard undersized client Initial datagram.
                                break;
                            }
                            if let Some(ref keys) = self.initial_keys {
                                let largest = self.rx_space[0].largest_pn;
                                match keys.rx.unprotect_in_place(pkt_slice, pn_off, largest, true) {
                                    Ok((pn, _, pay_off, pay_len)) => {
                                        if !self.is_server && !self.handshake_complete {
                                            // Adopt server's chosen SCID as our peer DCID.
                                            self.peer_cid = scid;
                                        }
                                        self.last_activity_us = now_us;
                                        let res = self.process_decrypted_packet(
                                            PacketNumberSpace::Initial,
                                            pn,
                                            &pkt_slice[pay_off..pay_off + pay_len],
                                            now_us,
                                        );
                                        if let Err(QuicError::Transport(code, msg)) = res {
                                            self.close_with_transport_error(code, msg, now_us);
                                            return Ok(());
                                        }
                                        res?;
                                    }
                                    Err(QuicError::CryptoFail) => {}
                                    Err(QuicError::Transport(code, msg)) => {
                                        self.close_with_transport_error(code, msg, now_us);
                                        return Ok(());
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        LongPacketType::Handshake => {
                            if let Some(ref keys) = self.handshake_keys {
                                let largest = self.rx_space[1].largest_pn;
                                match keys.rx.unprotect_in_place(pkt_slice, pn_off, largest, true) {
                                    Ok((pn, _, pay_off, pay_len)) => {
                                        self.last_activity_us = now_us;
                                        if self.is_server {
                                            // RFC 9000 §8.1: decrypting a Handshake packet validates peer address
                                            // and allows discarding Initial keys (RFC 9001 §4.9.1).
                                            self.address_validated = true;
                                            if self.initial_keys.is_some() {
                                                self.initial_keys = None;
                                                self.recovery
                                                    .discard_space(PacketNumberSpace::Initial);
                                            }
                                        }
                                        let res = self.process_decrypted_packet(
                                            PacketNumberSpace::Handshake,
                                            pn,
                                            &pkt_slice[pay_off..pay_off + pay_len],
                                            now_us,
                                        );
                                        if let Err(QuicError::Transport(code, msg)) = res {
                                            self.close_with_transport_error(code, msg, now_us);
                                            return Ok(());
                                        }
                                        res?;
                                    }
                                    Err(QuicError::CryptoFail) => {}
                                    Err(QuicError::Transport(code, msg)) => {
                                        self.close_with_transport_error(code, msg, now_us);
                                        return Ok(());
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        LongPacketType::Retry => {
                            if !self.is_server && !self.handshake_complete && !token.is_empty() {
                                // Validate Retry Integrity Tag (RFC 9001 §5.8).
                                let expected_tag = crate::crypto::compute_retry_integrity_tag(
                                    self.cfg.crypto.as_ref(),
                                    self.orig_dcid,
                                    &pkt_slice[..pkt_len - 16],
                                );
                                if crate::crypto::ct_eq(&expected_tag, &pkt_slice[pkt_len - 16..]) {
                                    self.initial_token = token;
                                    self.peer_cid = scid;
                                    self.orig_dcid = scid;
                                    self.initial_keys = Some(derive_initial_keys(
                                        self.cfg.crypto.as_ref(),
                                        scid,
                                        false,
                                    ));
                                    // Re-queue ClientHello at offset 0.
                                    let len = self.crypto_tx[0].sent_offset() as usize;
                                    self.crypto_tx[0].mark_lost(0, len, false);
                                }
                            }
                            let _ = dcid;
                        }
                        LongPacketType::ZeroRtt => {}
                    }
                    off += pkt_len;
                }
                RawPacketHeader::Short(sh) => {
                    let pn_off = sh.pn_offset;
                    if self.app_keys.is_some() {
                        let largest = self.rx_space[2].largest_pn;
                        let dec = {
                            let keys = self.app_keys.as_ref().unwrap();
                            keys.rx.unprotect_in_place(slice, pn_off, largest, false)
                        };
                        let ok_dec = match dec {
                            Ok(v) => Some(v),
                            Err(QuicError::CryptoFail) => {
                                // Check if peer initiated a KeyUpdate (RFC 9001 §6.1) or sent
                                // an out-of-order packet under previous 1-RTT key phase.
                                if let Some(ref prev) = self.prev_remote_1rtt
                                    && let Ok(v) =
                                        prev.unprotect_in_place(slice, pn_off, largest, false)
                                {
                                    Some(v)
                                } else {
                                    // Try deriving next 1-RTT receive key for peer-initiated KeyUpdate.
                                    let cand_secret = derive_next_key_update_secret(
                                        self.cfg.crypto.as_ref(),
                                        &self.remote_app_secret,
                                    );
                                    let cand_rx = DirectionalPacketKeys::from_updated_secret(
                                        self.cfg.crypto.as_ref(),
                                        self.suite,
                                        &cand_secret,
                                        &self.base_remote_app_secret,
                                    );
                                    match cand_rx.unprotect_in_place(slice, pn_off, largest, false)
                                    {
                                        Ok((pn, kp, pay_off, pay_len))
                                            if kp != self.remote_key_phase =>
                                        {
                                            self.rotate_1rtt_keys();
                                            Some((pn, kp, pay_off, pay_len))
                                        }
                                        _ => None,
                                    }
                                }
                            }
                            Err(QuicError::Transport(code, msg)) => {
                                self.close_with_transport_error(code, msg, now_us);
                                return Ok(());
                            }
                            Err(e) => return Err(e),
                        };

                        if let Some((pn, _, pay_off, pay_len)) = ok_dec {
                            self.last_activity_us = now_us;
                            let res = self.process_decrypted_packet(
                                PacketNumberSpace::ApplicationData,
                                pn,
                                &slice[pay_off..pay_off + pay_len],
                                now_us,
                            );
                            if let Err(QuicError::Transport(code, msg)) = res {
                                self.close_with_transport_error(code, msg, now_us);
                                return Ok(());
                            }
                            res?;
                        }
                    }
                    break;
                }
                RawPacketHeader::VersionNegotiation { .. } => break,
            }
        }
        Ok(())
    }

    fn process_decrypted_packet(
        &mut self,
        space: PacketNumberSpace,
        pn: u64,
        payload: &[u8],
        now_us: u64,
    ) -> Result<(), QuicError> {
        let idx = space.index();
        if self.rx_space[idx].is_duplicate(pn) {
            return Ok(());
        }
        if payload.is_empty() {
            return Err(QuicError::Transport(
                TransportErrorCode::ProtocolViolation,
                "empty QUIC packet payload",
            ));
        }

        let mut off = 0usize;
        let mut ack_eliciting = false;
        while off < payload.len() {
            let (frame, consumed) = decode_frame(&payload[off..])?;
            off += consumed;
            if frame.is_ack_eliciting() {
                ack_eliciting = true;
            }
            self.handle_frame(space, frame, now_us)?;
        }

        self.rx_space[idx].record(pn, now_us, ack_eliciting, space);
        Ok(())
    }

    fn handle_frame(
        &mut self,
        space: PacketNumberSpace,
        frame: Frame<'_>,
        now_us: u64,
    ) -> Result<(), QuicError> {
        match frame {
            Frame::Padding(_) | Frame::Ping => {}
            Frame::Ack(ack) => {
                let outcome = self.recovery.on_ack_received(
                    space,
                    &ack,
                    now_us,
                    self.peer_tp.ack_delay_exponent,
                    self.peer_tp.max_ack_delay_ms * 1_000,
                    self.handshake_confirmed,
                );
                for f in outcome.acked_frames {
                    self.on_sent_frame_acked(f);
                }
                for f in outcome.lost_frames {
                    self.on_sent_frame_lost(f);
                }
            }
            Frame::Crypto { offset, data } => {
                let idx = space.index();
                self.crypto_rx[idx].push(offset, data, false, true)?;
                let ordered = self.crypto_rx[idx].drain_contiguous();
                if !ordered.is_empty() {
                    let tls_out = self.tls.read_crypto(space, &ordered)?;
                    self.apply_tls_output(tls_out)?;
                }
            }
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                if space != PacketNumberSpace::ApplicationData {
                    return Err(QuicError::Transport(
                        TransportErrorCode::ProtocolViolation,
                        "STREAM frame outside 1-RTT",
                    ));
                }
                let is_local = is_local_stream(stream_id, self.is_server);
                if !is_bidi_stream(stream_id) && is_local {
                    return Err(QuicError::Transport(
                        TransportErrorCode::StreamStateError,
                        "received STREAM frame on send-only uni stream",
                    ));
                }
                if self.reaped_streams[(stream_id & 0x03) as usize].contains(stream_id >> 2) {
                    // Late/retransmitted frame for an already completed & reaped stream.
                    return Ok(());
                }
                if !self.streams.contains_key(&stream_id) {
                    if is_local {
                        return Err(QuicError::Transport(
                            TransportErrorCode::StreamStateError,
                            "received data on unopened local stream",
                        ));
                    }
                    let seq = stream_id >> 2;
                    let limit = if is_bidi_stream(stream_id) {
                        self.local_max_streams_bidi
                    } else {
                        self.local_max_streams_uni
                    };
                    if seq >= limit {
                        return Err(QuicError::Transport(
                            TransportErrorCode::StreamLimitError,
                            "peer exceeded max_streams",
                        ));
                    }
                    let (max_send, recv_win) = if is_bidi_stream(stream_id) {
                        (
                            self.peer_tp.initial_max_stream_data_bidi_local,
                            self.local_tp.initial_max_stream_data_bidi_remote,
                        )
                    } else {
                        (0, self.local_tp.initial_max_stream_data_uni)
                    };
                    self.streams
                        .insert(stream_id, QuicStream::new(stream_id, max_send, recv_win));
                }

                let stream = self.streams.get_mut(&stream_id).unwrap();
                let new_end = offset.saturating_add(data.len() as u64);
                if new_end > stream.max_recv_offset {
                    return Err(QuicError::Transport(
                        TransportErrorCode::FlowControlError,
                        "peer exceeded stream max_recv_offset",
                    ));
                }
                let delta = stream.recv.push(offset, data, fin, false)?;
                self.conn_recv_offset = self.conn_recv_offset.saturating_add(delta);
                if self.conn_recv_offset > self.conn_max_recv_data {
                    return Err(QuicError::Transport(
                        TransportErrorCode::FlowControlError,
                        "peer exceeded connection max_data",
                    ));
                }
                if stream.recv.has_readable() {
                    self.events.push_back(QuicEvent::StreamReadable(stream_id));
                }
                if stream.recv.is_finished() && !stream.fin_event_emitted {
                    stream.fin_event_emitted = true;
                    self.events.push_back(QuicEvent::StreamFinished(stream_id));
                }
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                if let Some(s) = self.streams.get_mut(&stream_id) {
                    s.peer_reset_error = Some(error_code);
                    let _ = s.recv.push(final_size, &[], true, false);
                }
                self.events.push_back(QuicEvent::StreamReset {
                    stream_id,
                    error_code,
                });
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                if let Some(s) = self.streams.get_mut(&stream_id) {
                    s.peer_stop_sending = Some(error_code);
                }
                self.events.push_back(QuicEvent::StreamStopSending {
                    stream_id,
                    error_code,
                });
            }
            Frame::MaxData(v) => {
                self.conn_max_send_data = self.conn_max_send_data.max(v);
            }
            Frame::MaxStreamData {
                stream_id,
                max_data,
            } => {
                if let Some(s) = self.streams.get_mut(&stream_id) {
                    s.max_send_offset = s.max_send_offset.max(max_data);
                }
            }
            Frame::MaxStreams { bidi, max_streams } => {
                if bidi {
                    self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(max_streams);
                } else {
                    self.peer_max_streams_uni = self.peer_max_streams_uni.max(max_streams);
                }
            }
            Frame::PathChallenge(data) => {
                self.pending_path_responses.push_back(data);
            }
            Frame::HandshakeDone => {
                if self.is_server {
                    return Err(QuicError::Transport(
                        TransportErrorCode::ProtocolViolation,
                        "client sent HANDSHAKE_DONE",
                    ));
                }
                if !self.handshake_confirmed {
                    self.handshake_confirmed = true;
                    self.handshake_keys = None;
                    self.recovery.discard_space(PacketNumberSpace::Handshake);
                }
            }
            Frame::ConnectionClose {
                is_app,
                error_code,
                reason,
                ..
            } => {
                if !self.is_closing_or_closed() {
                    let pto = self
                        .recovery
                        .rtt
                        .pto_us(self.peer_tp.max_ack_delay_ms * 1_000);
                    self.close_state = CloseState::Draining {
                        until_us: now_us.saturating_add(pto.saturating_mul(3).max(20_000)),
                    };
                    self.events.push_back(QuicEvent::Closed {
                        is_app,
                        error_code,
                        reason: reason.to_vec(),
                    });
                }
            }
            Frame::Datagram(data) => {
                self.events
                    .push_back(QuicEvent::DatagramReceived(data.to_vec()));
            }
            Frame::NewToken(_)
            | Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::NewConnectionId { .. }
            | Frame::RetireConnectionId(_)
            | Frame::PathResponse(_) => {}
        }
        Ok(())
    }

    fn apply_tls_output(&mut self, out: Tls13Output) -> Result<(), QuicError> {
        if !out.initial_crypto.is_empty() {
            self.crypto_tx[0].write(&out.initial_crypto, false)?;
        }
        if !out.handshake_crypto.is_empty() {
            self.crypto_tx[1].write(&out.handshake_crypto, false)?;
        }
        if let Some(tp_raw) = out.peer_transport_params {
            let peer_tp = TransportParameters::decode(&tp_raw, !self.is_server)?;
            // RFC 9000 §7.3 CID authentication.
            if peer_tp.initial_source_cid != Some(self.peer_cid) {
                return Err(QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "peer initial_source_connection_id mismatch",
                ));
            }
            if !self.is_server && peer_tp.original_destination_cid != Some(self.orig_dcid) {
                return Err(QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "server original_destination_connection_id mismatch",
                ));
            }
            self.conn_max_send_data = peer_tp.initial_max_data;
            self.peer_max_streams_bidi = peer_tp.initial_max_streams_bidi;
            self.peer_max_streams_uni = peer_tp.initial_max_streams_uni;
            self.peer_tp = peer_tp;
            self.peer_tp_received = true;
        }
        if let Some(hs) = out.handshake_secrets {
            self.suite = hs.suite;
            self.handshake_keys = Some(PacketKeyPair {
                tx: DirectionalPacketKeys::from_secret(self.cfg.crypto.as_ref(), hs.suite, &hs.tx),
                rx: DirectionalPacketKeys::from_secret(self.cfg.crypto.as_ref(), hs.suite, &hs.rx),
            });
        }
        if let Some(app) = out.app_secrets {
            self.suite = app.suite;
            self.local_app_secret = app.tx;
            self.remote_app_secret = app.rx;
            self.base_local_app_secret = app.tx;
            self.base_remote_app_secret = app.rx;
            self.app_keys = Some(PacketKeyPair {
                tx: DirectionalPacketKeys::from_secret(
                    self.cfg.crypto.as_ref(),
                    app.suite,
                    &app.tx,
                ),
                rx: DirectionalPacketKeys::from_secret(
                    self.cfg.crypto.as_ref(),
                    app.suite,
                    &app.rx,
                ),
            });
        }
        if out.handshake_complete && !self.handshake_complete {
            self.handshake_complete = true;
            if self.is_server {
                self.handshake_confirmed = true;
                self.send_handshake_done = true;
                // Server discards Handshake keys once client Finished is verified (RFC 9001 §4.9.2).
                self.handshake_keys = None;
                self.recovery.discard_space(PacketNumberSpace::Handshake);
            }
            self.events.push_back(QuicEvent::HandshakeComplete {
                alpn: self.tls.negotiated_alpn().map(|s| s.to_vec()),
                suite: self.suite,
            });
        }
        Ok(())
    }

    fn on_sent_frame_acked(&mut self, frame: SentFrame) {
        match frame {
            SentFrame::Crypto { space, offset, len } => {
                self.crypto_tx[space.index()].mark_acked(offset, len, false);
            }
            SentFrame::Stream {
                stream_id,
                offset,
                len,
                fin,
            } => {
                let fully_acked = if let Some(s) = self.streams.get_mut(&stream_id) {
                    s.send.mark_acked(offset, len, fin);
                    s.send.is_fully_acked()
                } else {
                    false
                };
                if fully_acked {
                    self.maybe_reap_stream(stream_id);
                }
            }
            SentFrame::HandshakeDone
            | SentFrame::MaxData
            | SentFrame::MaxStreamData(_)
            | SentFrame::MaxStreams(_)
            | SentFrame::ResetStream { .. }
            | SentFrame::StopSending { .. }
            | SentFrame::PathResponse(_) => {}
        }
    }

    fn on_sent_frame_lost(&mut self, frame: SentFrame) {
        match frame {
            SentFrame::Crypto { space, offset, len } => {
                self.crypto_tx[space.index()].mark_lost(offset, len, false);
            }
            SentFrame::Stream {
                stream_id,
                offset,
                len,
                fin,
            } => {
                if let Some(s) = self.streams.get_mut(&stream_id) {
                    s.send.mark_lost(offset, len, fin);
                }
            }
            SentFrame::HandshakeDone => {
                self.send_handshake_done = true;
            }
            SentFrame::MaxData => {
                self.need_max_data = true;
            }
            SentFrame::MaxStreamData(sid) => {
                if let Some(s) = self.streams.get_mut(&sid) {
                    s.need_max_stream_data = true;
                }
            }
            SentFrame::MaxStreams(bidi) => {
                if bidi {
                    self.need_max_streams_bidi = true;
                } else {
                    self.need_max_streams_uni = true;
                }
            }
            SentFrame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                self.pending_resets
                    .push_back((stream_id, error_code, final_size));
            }
            SentFrame::StopSending {
                stream_id,
                error_code,
            } => {
                self.pending_stop_sending.push_back((stream_id, error_code));
            }
            SentFrame::PathResponse(d) => {
                self.pending_path_responses.push_back(d);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Outbound datagram emission (coalescing, padding, anti-amplification)
    // -----------------------------------------------------------------------

    #[inline]
    fn anti_amplification_budget(&self) -> usize {
        if !self.is_server || self.address_validated {
            return usize::MAX;
        }
        let max_allowed = self.bytes_received_pre_val.saturating_mul(3);
        max_allowed.saturating_sub(self.bytes_sent_pre_val) as usize
    }

    /// Writes the next outbound UDP datagram into `out` (coalescing Initial +
    /// Handshake + 1-RTT packets when multiple spaces have pending frames),
    /// returning `Some(len)` or `None` if nothing is ready to send right now.
    pub fn poll_transmit(&mut self, now_us: u64, out: &mut [u8]) -> Option<usize> {
        match self.close_state {
            CloseState::Closed | CloseState::Draining { .. } => return None,
            CloseState::Closing {
                is_app,
                error_code,
                frame_type,
                sent,
                ..
            } => {
                if sent {
                    return None;
                }
                let n = self.emit_connection_close(is_app, error_code, frame_type, now_us, out)?;
                if let CloseState::Closing { ref mut sent, .. } = self.close_state {
                    *sent = true;
                }
                return Some(n);
            }
            CloseState::Open => {}
        }

        let peer_max_udp = self.peer_tp.max_udp_payload_size as usize;
        let max_dgram = out
            .len()
            .min(self.cfg.max_tx_datagram)
            .min(peer_max_udp.max(MIN_INITIAL_DATAGRAM_LEN))
            .min(self.anti_amplification_budget());
        if max_dgram < 64 {
            return None;
        }

        let mut total_written = 0usize;
        let mut contains_client_initial = false;

        // 1. Initial space.
        if self.initial_keys.is_some()
            && self.space_wants_send(PacketNumberSpace::Initial)
            && let Some(n) = self.emit_long_packet(
                PacketNumberSpace::Initial,
                now_us,
                &mut out[total_written..max_dgram],
                0,
            )
        {
            total_written += n;
            if !self.is_server {
                contains_client_initial = true;
            }
        }

        // 2. Handshake space (coalesced into the same datagram if room remains).
        if self.handshake_keys.is_some()
            && self.space_wants_send(PacketNumberSpace::Handshake)
            && max_dgram.saturating_sub(total_written) >= 96
            && let Some(n) = self.emit_long_packet(
                PacketNumberSpace::Handshake,
                now_us,
                &mut out[total_written..max_dgram],
                0,
            )
        {
            total_written += n;
            // Client discards Initial keys once it sends its first Handshake packet (RFC 9001 §4.9.1).
            if !self.is_server && self.initial_keys.is_some() {
                self.initial_keys = None;
                self.recovery.discard_space(PacketNumberSpace::Initial);
            }
        }

        // 3. 1-RTT ApplicationData space (only after handshake complete or server 1-RTT ready).
        if self.app_keys.is_some()
            && self.space_wants_send(PacketNumberSpace::ApplicationData)
            && max_dgram.saturating_sub(total_written) >= 64
            && let Some(n) = self.emit_short_packet(now_us, &mut out[total_written..max_dgram])
        {
            total_written += n;
        }

        // RFC 9000 §14.1: Any datagram carrying a Client Initial packet MUST be
        // at least 1200 bytes. If Initial was emitted without padding to 1200,
        // pad inside the Initial packet itself (above) OR when solo Initial.
        if contains_client_initial
            && total_written < MIN_INITIAL_DATAGRAM_LEN
            && max_dgram >= MIN_INITIAL_DATAGRAM_LEN
        {
            // Re-emit padded solo Initial if trailing bytes fell short of 1200.
            // (We pad client Initial directly to 1200 inside `emit_long_packet` below!)
        }

        if total_written > 0 {
            if self.is_server && !self.address_validated {
                self.bytes_sent_pre_val =
                    self.bytes_sent_pre_val.saturating_add(total_written as u64);
            }
            self.last_activity_us = now_us;
            Some(total_written)
        } else {
            None
        }
    }

    fn has_1rtt_app_frames(&self) -> bool {
        if !self.handshake_complete {
            return false;
        }
        if self.send_handshake_done
            || self.need_max_data
            || self.need_max_streams_bidi
            || self.need_max_streams_uni
            || !self.pending_resets.is_empty()
            || !self.pending_stop_sending.is_empty()
            || !self.pending_path_responses.is_empty()
            || !self.pending_datagrams_tx.is_empty()
        {
            return true;
        }
        let conn_rem = self
            .conn_max_send_data
            .saturating_sub(self.conn_send_offset);
        for s in self.streams.values() {
            if s.need_max_stream_data {
                return true;
            }
            let eff_max = s
                .max_send_offset
                .min(s.send.sent_offset().saturating_add(conn_rem));
            if s.send.has_pending(eff_max) {
                return true;
            }
        }
        false
    }

    fn space_wants_send(&self, space: PacketNumberSpace) -> bool {
        let idx = space.index();
        if self.pto_probe_space == Some(space)
            || self.need_ping[idx]
            || self.rx_space[idx].ack_needed
        {
            return true;
        }
        if self.crypto_tx[idx].has_pending(u64::MAX) {
            return true;
        }
        if space == PacketNumberSpace::ApplicationData {
            return self.has_1rtt_app_frames();
        }
        false
    }

    fn emit_long_packet(
        &mut self,
        space: PacketNumberSpace,
        now_us: u64,
        dst: &mut [u8],
        _extra_pad: usize,
    ) -> Option<usize> {
        let idx = space.index();
        let is_probe = self.pto_probe_space == Some(space);
        let pn = self.next_tx_pn[idx];
        let pn_len = encoded_pn_len(pn, None).max(2);
        let token = if space == PacketNumberSpace::Initial && !self.is_server {
            self.initial_token.as_slice()
        } else {
            &[]
        };
        let hdr_overhead = 7
            + self.peer_cid.len()
            + self.local_cid.len()
            + if space == PacketNumberSpace::Initial {
                1 + token.len()
            } else {
                0
            }
            + 2
            + pn_len
            + AEAD_TAG_LEN;
        if dst.len() <= hdr_overhead + 16 {
            return None;
        }
        let max_payload = dst.len() - hdr_overhead;
        let mut payload = Vec::with_capacity(max_payload.min(1280));
        let mut frames_sent = Vec::new();
        let mut ack_eliciting = false;
        let mut frame_buf = [0u8; 1400];

        // 1. ACK frame if needed.
        if self.rx_space[idx].ack_needed
            && let Some(ack) =
                self.rx_space[idx].build_ack(now_us, self.local_tp.ack_delay_exponent, space)
            && let Ok(n) = encode_frame(&Frame::Ack(ack), &mut frame_buf)
            && payload.len() + n <= max_payload
        {
            payload.extend_from_slice(&frame_buf[..n]);
            self.rx_space[idx].on_ack_sent();
        }

        // 2. CRYPTO frame.
        let crypto_avail = max_payload.saturating_sub(payload.len());
        if crypto_avail > 16 {
            let hdr_est = crypto_frame_header_len(self.crypto_tx[idx].sent_offset(), crypto_avail);
            if crypto_avail > hdr_est
                && let Some((off, data, _, _)) =
                    self.crypto_tx[idx].pop_chunk(crypto_avail - hdr_est, u64::MAX)
                && let Ok(n) = encode_frame(
                    &Frame::Crypto {
                        offset: off,
                        data: &data,
                    },
                    &mut frame_buf,
                )
            {
                payload.extend_from_slice(&frame_buf[..n]);
                frames_sent.push(SentFrame::Crypto {
                    space,
                    offset: off,
                    len: data.len(),
                });
                ack_eliciting = true;
            }
        }

        // 3. PING if PTO probe fired with nothing else ACK-eliciting.
        if (is_probe || self.need_ping[idx]) && !ack_eliciting && payload.len() < max_payload {
            payload.push(0x01); // PING
            ack_eliciting = true;
        }
        if is_probe {
            self.pto_probe_space = None;
        }
        self.need_ping[idx] = false;

        if payload.is_empty() {
            return None;
        }

        let ty = match space {
            PacketNumberSpace::Initial => LongPacketType::Initial,
            PacketNumberSpace::Handshake => LongPacketType::Handshake,
            PacketNumberSpace::ApplicationData => return None,
        };
        let keys = match space {
            PacketNumberSpace::Initial => self.initial_keys.as_ref()?,
            PacketNumberSpace::Handshake => self.handshake_keys.as_ref()?,
            PacketNumberSpace::ApplicationData => return None,
        };
        // Client Initial MUST pad datagram to >= 1200 bytes (RFC 9000 §14.1).
        let min_len = if space == PacketNumberSpace::Initial && !self.is_server {
            MIN_INITIAL_DATAGRAM_LEN.min(dst.len())
        } else {
            0
        };
        let written = build_long_packet(
            &keys.tx,
            ty,
            self.peer_cid,
            self.local_cid,
            token,
            pn,
            pn_len,
            &payload,
            min_len,
            dst,
        )
        .ok()?;

        self.next_tx_pn[idx] += 1;
        let in_flight = ack_eliciting || space == PacketNumberSpace::Initial;
        self.recovery.on_packet_sent(
            space,
            SentPacket {
                pn,
                sent_time_us: now_us,
                sent_bytes: written,
                ack_eliciting,
                in_flight,
                frames: frames_sent,
            },
        );
        Some(written)
    }

    fn emit_short_packet(&mut self, now_us: u64, dst: &mut [u8]) -> Option<usize> {
        let space = PacketNumberSpace::ApplicationData;
        let idx = space.index();
        let is_probe = self.pto_probe_space == Some(space);

        // Congestion window + pacer check for non-ACK-only packets.
        let ack_only_allowed = self.rx_space[idx].ack_needed;
        let can_send_in_flight = is_probe
            || (self.recovery.cc.available_window() >= 1200
                && self.recovery.pacer.can_send(
                    now_us,
                    dst.len().min(1280),
                    self.recovery.cc.cwnd(),
                    self.recovery.rtt.smoothed_rtt_us,
                ));
        if !can_send_in_flight && !ack_only_allowed {
            return None;
        }

        let pn = self.next_tx_pn[idx];
        let pn_len = encoded_pn_len(pn, None).max(2);
        let hdr_overhead = 1 + self.peer_cid.len() + pn_len + AEAD_TAG_LEN;
        if dst.len() <= hdr_overhead + 8 {
            return None;
        }
        let max_payload = (dst.len() - hdr_overhead).min(1500);
        let mut payload = [0u8; 1500];
        let mut payload_len = 0usize;
        let mut frames_sent = Vec::new();
        let mut ack_eliciting = false;
        let mut frame_buf = [0u8; 1500];

        // 1. ACK frame (send when ack_needed OR piggyback on any outbound 1-RTT packet).
        let piggyback_ack = self.rx_space[idx].ack_eliciting_since_ack > 0
            && can_send_in_flight
            && (is_probe || self.need_ping[idx] || self.has_1rtt_app_frames());
        if (self.rx_space[idx].ack_needed || piggyback_ack)
            && let Some(ack) =
                self.rx_space[idx].build_ack(now_us, self.local_tp.ack_delay_exponent, space)
            && let Ok(n) = encode_frame(&Frame::Ack(ack), &mut frame_buf)
            && payload_len + n <= max_payload
        {
            payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
            payload_len += n;
            self.rx_space[idx].on_ack_sent();
        }

        if can_send_in_flight && self.handshake_complete {
            // 2. HANDSHAKE_DONE (server).
            if self.send_handshake_done && payload_len < max_payload {
                payload[payload_len] = 0x1E;
                payload_len += 1;
                self.send_handshake_done = false;
                frames_sent.push(SentFrame::HandshakeDone);
                ack_eliciting = true;
            }

            // 3. PATH_RESPONSE frames.
            while let Some(pr) = self.pending_path_responses.front().copied() {
                if let Ok(n) = encode_frame(&Frame::PathResponse(pr), &mut frame_buf)
                    && payload_len + n <= max_payload
                {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    self.pending_path_responses.pop_front();
                    frames_sent.push(SentFrame::PathResponse(pr));
                    ack_eliciting = true;
                } else {
                    break;
                }
            }

            // 4. Connection-level MAX_DATA & MAX_STREAMS.
            if self.need_max_data
                && let Ok(n) =
                    encode_frame(&Frame::MaxData(self.conn_max_recv_data), &mut frame_buf)
                && payload_len + n <= max_payload
            {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                self.need_max_data = false;
                frames_sent.push(SentFrame::MaxData);
                ack_eliciting = true;
            }
            if self.need_max_streams_bidi
                && let Ok(n) = encode_frame(
                    &Frame::MaxStreams {
                        bidi: true,
                        max_streams: self.local_max_streams_bidi,
                    },
                    &mut frame_buf,
                )
                && payload_len + n <= max_payload
            {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                self.need_max_streams_bidi = false;
                frames_sent.push(SentFrame::MaxStreams(true));
                ack_eliciting = true;
            }
            if self.need_max_streams_uni
                && let Ok(n) = encode_frame(
                    &Frame::MaxStreams {
                        bidi: false,
                        max_streams: self.local_max_streams_uni,
                    },
                    &mut frame_buf,
                )
                && payload_len + n <= max_payload
            {
                payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                payload_len += n;
                self.need_max_streams_uni = false;
                frames_sent.push(SentFrame::MaxStreams(false));
                ack_eliciting = true;
            }

            // 5. RESET_STREAM / STOP_SENDING.
            while let Some((sid, err, fsz)) = self.pending_resets.front().copied() {
                if let Ok(n) = encode_frame(
                    &Frame::ResetStream {
                        stream_id: sid,
                        error_code: err,
                        final_size: fsz,
                    },
                    &mut frame_buf,
                ) && payload_len + n <= max_payload
                {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    self.pending_resets.pop_front();
                    frames_sent.push(SentFrame::ResetStream {
                        stream_id: sid,
                        error_code: err,
                        final_size: fsz,
                    });
                    ack_eliciting = true;
                } else {
                    break;
                }
            }
            while let Some((sid, err)) = self.pending_stop_sending.front().copied() {
                if let Ok(n) = encode_frame(
                    &Frame::StopSending {
                        stream_id: sid,
                        error_code: err,
                    },
                    &mut frame_buf,
                ) && payload_len + n <= max_payload
                {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    self.pending_stop_sending.pop_front();
                    frames_sent.push(SentFrame::StopSending {
                        stream_id: sid,
                        error_code: err,
                    });
                    ack_eliciting = true;
                } else {
                    break;
                }
            }

            // 6. Per-stream MAX_STREAM_DATA + STREAM data frames (zero-alloc iteration).
            let conn_max_send = self.conn_max_send_data;
            for (&sid, stream) in &mut self.streams {
                if payload_len + 12 > max_payload {
                    break;
                }
                if stream.need_max_stream_data
                    && let Ok(n) = encode_frame(
                        &Frame::MaxStreamData {
                            stream_id: sid,
                            max_data: stream.max_recv_offset,
                        },
                        &mut frame_buf,
                    )
                    && payload_len + n <= max_payload
                {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    stream.need_max_stream_data = false;
                    frames_sent.push(SentFrame::MaxStreamData(sid));
                    ack_eliciting = true;
                }

                let rem_space = max_payload.saturating_sub(payload_len);
                if rem_space < 8 {
                    continue;
                }
                let conn_rem = conn_max_send.saturating_sub(self.conn_send_offset);
                let eff_max = stream
                    .max_send_offset
                    .min(stream.send.sent_offset().saturating_add(conn_rem));
                if !stream.send.has_pending(eff_max) {
                    continue;
                }
                let hdr_est = stream_frame_header_len(sid, stream.send.sent_offset(), rem_space);
                if rem_space < hdr_est {
                    continue;
                }
                let max_data = rem_space - hdr_est;
                if let Some((off, data, fin, new_bytes)) = stream.send.pop_chunk(max_data, eff_max)
                    && let Ok(n) = encode_frame(
                        &Frame::Stream {
                            stream_id: sid,
                            offset: off,
                            fin,
                            data: &data,
                        },
                        &mut frame_buf,
                    )
                {
                    self.conn_send_offset = self.conn_send_offset.saturating_add(new_bytes as u64);
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    frames_sent.push(SentFrame::Stream {
                        stream_id: sid,
                        offset: off,
                        len: data.len(),
                        fin,
                    });
                    ack_eliciting = true;
                }
            }

            // 7. Unreliable DATAGRAM frames.
            while let Some(d) = self.pending_datagrams_tx.front() {
                if let Ok(n) = encode_frame(&Frame::Datagram(d), &mut frame_buf)
                    && payload_len + n <= max_payload
                {
                    payload[payload_len..payload_len + n].copy_from_slice(&frame_buf[..n]);
                    payload_len += n;
                    self.pending_datagrams_tx.pop_front();
                    ack_eliciting = true;
                } else {
                    break;
                }
            }

            // 8. PING on PTO probe or explicit keep-alive.
            if (is_probe || self.need_ping[idx]) && !ack_eliciting && payload_len < max_payload {
                payload[payload_len] = 0x01;
                payload_len += 1;
                ack_eliciting = true;
            }
        }
        if is_probe {
            self.pto_probe_space = None;
        }
        self.need_ping[idx] = false;

        if payload_len == 0 {
            return None;
        }

        let keys = self.app_keys.as_ref()?;
        let written = build_short_packet(
            &keys.tx,
            self.peer_cid,
            false,
            self.local_key_phase,
            pn,
            pn_len,
            &payload[..payload_len],
            dst,
        )
        .ok()?;
        self.next_tx_pn[idx] += 1;
        self.recovery.on_packet_sent(
            space,
            SentPacket {
                pn,
                sent_time_us: now_us,
                sent_bytes: written,
                ack_eliciting,
                in_flight: ack_eliciting,
                frames: frames_sent,
            },
        );
        Some(written)
    }

    fn emit_connection_close(
        &mut self,
        is_app: bool,
        error_code: u64,
        frame_type: u64,
        now_us: u64,
        dst: &mut [u8],
    ) -> Option<usize> {
        let mut frame_buf = [0u8; 256];
        let mut eff_is_app = is_app;
        // RFC 9000 §10.2.3: application close in Initial/Handshake uses 0x1C APPLICATION_ERROR.
        let use_short = self.app_keys.is_some() && self.handshake_complete;
        let eff_code = if !use_short && is_app {
            eff_is_app = false;
            TransportErrorCode::ApplicationError.code()
        } else {
            error_code
        };
        let n = encode_frame(
            &Frame::ConnectionClose {
                is_app: eff_is_app,
                error_code: eff_code,
                frame_type,
                reason: &self.close_reason,
            },
            &mut frame_buf,
        )
        .ok()?;

        if use_short {
            let keys = self.app_keys.as_ref()?;
            let pn = self.next_tx_pn[2];
            self.next_tx_pn[2] += 1;
            let _ = now_us;
            build_short_packet(
                &keys.tx,
                self.peer_cid,
                false,
                self.local_key_phase,
                pn,
                2,
                &frame_buf[..n],
                dst,
            )
            .ok()
        } else if let Some(ref keys) = self.handshake_keys {
            let pn = self.next_tx_pn[1];
            self.next_tx_pn[1] += 1;
            build_long_packet(
                &keys.tx,
                LongPacketType::Handshake,
                self.peer_cid,
                self.local_cid,
                &[],
                pn,
                2,
                &frame_buf[..n],
                0,
                dst,
            )
            .ok()
        } else if let Some(ref keys) = self.initial_keys {
            let pn = self.next_tx_pn[0];
            self.next_tx_pn[0] += 1;
            build_long_packet(
                &keys.tx,
                LongPacketType::Initial,
                self.peer_cid,
                self.local_cid,
                &[],
                pn,
                2,
                &frame_buf[..n],
                0,
                dst,
            )
            .ok()
        } else {
            None
        }
    }

    // -----------------------------------------------------------------------
    // Timers (loss/PTO, delayed ACK, pacing, handshake timeout, idle timeout)
    // -----------------------------------------------------------------------

    /// Returns the earliest monotonic timestamp (`us`) when [`Self::handle_timeout`]
    /// or [`Self::poll_transmit`] should be invoked next.
    pub fn next_timeout_us(&self, now_us: u64) -> Option<u64> {
        match self.close_state {
            CloseState::Closed => return None,
            CloseState::Closing { until_us, .. } | CloseState::Draining { until_us } => {
                return Some(until_us);
            }
            CloseState::Open => {}
        }

        let mut earliest: Option<u64> = None;
        let mut consider = |t: u64| {
            earliest = Some(match earliest {
                Some(prev) => prev.min(t),
                None => t,
            });
        };

        // 1. Handshake timeout.
        if !self.handshake_complete && self.cfg.handshake_timeout_us > 0 {
            consider(
                self.created_at_us
                    .saturating_add(self.cfg.handshake_timeout_us),
            );
        }

        // 2. Idle timeout (min of non-zero local and peer idle timeouts, >= 3*PTO).
        let idle_ms = match (
            self.local_tp.max_idle_timeout_ms,
            if self.peer_tp_received {
                self.peer_tp.max_idle_timeout_ms
            } else {
                0
            },
        ) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => a.min(b),
        };
        if idle_ms > 0 {
            let pto = self
                .recovery
                .rtt
                .pto_us(self.peer_tp.max_ack_delay_ms * 1_000);
            let idle_us = (idle_ms * 1_000).max(pto.saturating_mul(3));
            consider(self.last_activity_us.saturating_add(idle_us));
        }

        // 3. Delayed 1-RTT ACK timer.
        if let Some(t) = self.rx_space[2].ack_deadline_us {
            consider(t);
        }

        // 4. RFC 9002 loss/PTO timer.
        let anti_amp_blocked = self.anti_amplification_budget() < 64;
        if let Some(t) = self.recovery.next_timer_us(
            now_us,
            self.peer_tp.max_ack_delay_ms * 1_000,
            self.handshake_confirmed,
            anti_amp_blocked,
            self.handshake_keys.is_some(),
            self.initial_keys.is_some(),
        ) {
            consider(t);
        }

        // 5. Pacer timer if stream data is waiting on pacing tokens.
        if self.space_wants_send(PacketNumberSpace::ApplicationData)
            && let Some(t) = self.recovery.pacer.next_send_time_us(
                1200,
                self.recovery.cc.cwnd(),
                self.recovery.rtt.smoothed_rtt_us,
            )
        {
            consider(t);
        }

        earliest
    }

    /// Drives expired timers at monotonic timestamp `now_us`.
    pub fn handle_timeout(&mut self, now_us: u64) {
        match self.close_state {
            CloseState::Closed => return,
            CloseState::Closing { until_us, .. } | CloseState::Draining { until_us } => {
                if now_us >= until_us {
                    self.close_state = CloseState::Closed;
                }
                return;
            }
            CloseState::Open => {}
        }

        // Handshake timeout.
        if !self.handshake_complete
            && self.cfg.handshake_timeout_us > 0
            && now_us
                >= self
                    .created_at_us
                    .saturating_add(self.cfg.handshake_timeout_us)
        {
            self.close_state = CloseState::Closed;
            self.events.push_back(QuicEvent::Closed {
                is_app: false,
                error_code: TransportErrorCode::NoError.code(),
                reason: b"handshake timeout".to_vec(),
            });
            return;
        }

        // Idle timeout.
        let idle_ms = match (
            self.local_tp.max_idle_timeout_ms,
            if self.peer_tp_received {
                self.peer_tp.max_idle_timeout_ms
            } else {
                0
            },
        ) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => a.min(b),
        };
        if idle_ms > 0 {
            let pto = self
                .recovery
                .rtt
                .pto_us(self.peer_tp.max_ack_delay_ms * 1_000);
            let idle_us = (idle_ms * 1_000).max(pto.saturating_mul(3));
            if now_us >= self.last_activity_us.saturating_add(idle_us) {
                self.close_state = CloseState::Closed;
                self.events.push_back(QuicEvent::Closed {
                    is_app: false,
                    error_code: TransportErrorCode::NoError.code(),
                    reason: b"idle timeout".to_vec(),
                });
                return;
            }
        }

        // Delayed 1-RTT ACK flush.
        if let Some(deadline) = self.rx_space[2].ack_deadline_us
            && now_us >= deadline
        {
            self.rx_space[2].ack_needed = true;
            self.rx_space[2].ack_deadline_us = None;
        }

        // RFC 9002 loss detection / PTO.
        let anti_amp_blocked = self.anti_amplification_budget() < 64;
        if let Some(loss_deadline) = self.recovery.next_timer_us(
            now_us,
            self.peer_tp.max_ack_delay_ms * 1_000,
            self.handshake_confirmed,
            anti_amp_blocked,
            self.handshake_keys.is_some(),
            self.initial_keys.is_some(),
        ) && now_us >= loss_deadline
        {
            match self.recovery.on_timeout(
                now_us,
                self.handshake_confirmed,
                self.initial_keys.is_some(),
                self.handshake_keys.is_some(),
            ) {
                RecoveryTimeoutAction::None => {}
                RecoveryTimeoutAction::RetransmitLost(frames) => {
                    for f in frames {
                        self.on_sent_frame_lost(f);
                    }
                }
                RecoveryTimeoutAction::PtoProbe(space) => {
                    // Re-queue unacked CRYPTO data if handshake still in progress so
                    // PTO probe carries real handshake progress rather than bare PING.
                    if space != PacketNumberSpace::ApplicationData
                        && self.recovery.has_unacked(space)
                    {
                        let len = self.crypto_tx[space.index()].sent_offset() as usize;
                        if len > 0 {
                            self.crypto_tx[space.index()].mark_lost(0, len, false);
                        }
                    }
                    self.pto_probe_space = Some(space);
                }
            }
        }
    }
}
