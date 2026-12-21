//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` RFC 9114 HTTP/3 and
//! RFC 9204 QPACK (static table + literal + RFC 7541 Appendix B Huffman decoder).

use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    vec::Vec,
};

use crate::{
    connection::{QuicConnection, QuicEvent},
    error::QuicError,
    stream::is_bidi_stream,
    varint::{decode_varint, push_varint},
};

/// HTTP/3 ALPN protocol identifier (`"h3"`).
pub const H3_ALPN: &[u8] = b"h3";

// RFC 9114 §6.2 unidirectional stream types.
const H3_UNI_CONTROL: u64 = 0x00;
const H3_UNI_PUSH: u64 = 0x01;
const H3_UNI_QPACK_ENCODER: u64 = 0x02;
const H3_UNI_QPACK_DECODER: u64 = 0x03;

// RFC 9114 §7.2 HTTP/3 frame types.
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_FRAME_GOAWAY: u64 = 0x07;

// RFC 9114 §7.2.4 / RFC 9204 §5 SETTINGS identifiers.
const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

// RFC 9114 §8.1 HTTP/3 error codes.
/// `H3_NO_ERROR` (`0x0100`).
pub const H3_NO_ERROR: u64 = 0x0100;
/// `H3_FRAME_UNEXPECTED` (`0x0105`).
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
/// `H3_FRAME_ERROR` (`0x0106`).
pub const H3_FRAME_ERROR: u64 = 0x0106;
/// `QPACK_DECOMPRESSION_FAILED` (`0x0200`).
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;

/// Single HTTP/3 header `(name, value)` pair (lowercase ASCII field name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3Header {
    /// Header field name (for example `":method"`, `"content-type"`).
    pub name: String,
    /// Header field value.
    pub value: String,
}

impl H3Header {
    /// Constructs a new [`H3Header`].
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Application-facing HTTP/3 events emitted by [`H3Connection::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Event {
    /// Server received an HTTP/3 request header block on `stream_id`.
    Request {
        /// QUIC bidirectional stream ID.
        stream_id: u64,
        /// `:method` pseudo-header (for example `"GET"`).
        method: String,
        /// `:path` pseudo-header (for example `"/health"`).
        path: String,
        /// `:scheme` pseudo-header (for example `"https"`).
        scheme: String,
        /// `:authority` pseudo-header.
        authority: String,
        /// All non-pseudo headers.
        headers: Vec<H3Header>,
        /// `true` if the peer already sent `FIN` with no body.
        fin: bool,
    },
    /// Client received an HTTP/3 response header block on `stream_id`.
    Response {
        /// QUIC bidirectional stream ID.
        stream_id: u64,
        /// HTTP status code (for example `200`).
        status: u16,
        /// All non-pseudo headers.
        headers: Vec<H3Header>,
        /// `true` if the peer already sent `FIN` with no body.
        fin: bool,
    },
    /// Decoded HTTP/3 `DATA` frame payload on `stream_id`.
    Data {
        /// QUIC bidirectional stream ID.
        stream_id: u64,
        /// Payload bytes.
        data: Vec<u8>,
        /// `true` if the stream reached `FIN` after this data chunk.
        fin: bool,
    },
    /// Stream `stream_id` reached `FIN` cleanly.
    Finished(u64),
    /// Underlying QUIC connection closed.
    Closed {
        /// Error code.
        error_code: u64,
    },
}

#[derive(Debug, Default)]
struct BidiStreamParser {
    buf: Vec<u8>,
    headers_seen: bool,
    fin_received: bool,
    fin_emitted: bool,
}

#[derive(Debug, Default)]
struct UniStreamParser {
    stream_type: Option<u64>,
    buf: Vec<u8>,
}

/// Sans-IO RFC 9114 HTTP/3 connection layered over a [`QuicConnection`].
#[derive(Debug)]
pub struct H3Connection {
    is_server: bool,
    control_initialized: bool,
    peer_control_stream: Option<u64>,
    peer_settings_received: bool,
    uni_streams: BTreeMap<u64, UniStreamParser>,
    bidi_streams: BTreeMap<u64, BidiStreamParser>,
    events: VecDeque<H3Event>,
}

impl H3Connection {
    /// Creates an HTTP/3 session wrapper (`is_server = true` for servers,
    /// `false` for clients).
    pub fn new(is_server: bool) -> Self {
        Self {
            is_server,
            control_initialized: false,
            peer_control_stream: None,
            peer_settings_received: false,
            uni_streams: BTreeMap::new(),
            bidi_streams: BTreeMap::new(),
            events: VecDeque::new(),
        }
    }

    /// Initializes the local HTTP/3 Control + QPACK unidirectional streams once
    /// `conn.is_established()` becomes `true`. Safe to call repeatedly.
    pub fn ensure_initialized(&mut self, conn: &mut QuicConnection) -> Result<(), QuicError> {
        if self.control_initialized || !conn.is_established() {
            return Ok(());
        }
        // 1. Control stream (`0x00`) + SETTINGS frame (`0x04`).
        let ctrl_id = conn.open_uni_stream()?;
        let mut settings_payload = Vec::with_capacity(24);
        push_varint(&mut settings_payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY)?;
        push_varint(&mut settings_payload, 0)?;
        push_varint(&mut settings_payload, SETTINGS_QPACK_BLOCKED_STREAMS)?;
        push_varint(&mut settings_payload, 0)?;
        push_varint(&mut settings_payload, SETTINGS_MAX_FIELD_SECTION_SIZE)?;
        push_varint(&mut settings_payload, 16_384)?;

        let mut ctrl_bytes = Vec::with_capacity(32);
        push_varint(&mut ctrl_bytes, H3_UNI_CONTROL)?;
        push_varint(&mut ctrl_bytes, H3_FRAME_SETTINGS)?;
        push_varint(&mut ctrl_bytes, settings_payload.len() as u64)?;
        ctrl_bytes.extend_from_slice(&settings_payload);
        conn.stream_send(ctrl_id, &ctrl_bytes, false)?;

        // 2. QPACK Encoder (`0x02`) and Decoder (`0x03`) uni streams (empty, zero dynamic table).
        let enc_id = conn.open_uni_stream()?;
        conn.stream_send(enc_id, &[H3_UNI_QPACK_ENCODER as u8], false)?;
        let dec_id = conn.open_uni_stream()?;
        conn.stream_send(dec_id, &[H3_UNI_QPACK_DECODER as u8], false)?;

        self.control_initialized = true;
        Ok(())
    }

    /// Drains [`QuicEvent`]s from `conn`, decodes HTTP/3 frames, and returns
    /// the next [`H3Event`].
    pub fn poll(&mut self, conn: &mut QuicConnection) -> Result<Option<H3Event>, QuicError> {
        self.ensure_initialized(conn)?;

        while let Some(ev) = conn.poll_event() {
            match ev {
                QuicEvent::HandshakeComplete { .. } => {
                    self.ensure_initialized(conn)?;
                }
                QuicEvent::StreamReadable(sid) | QuicEvent::StreamFinished(sid) => {
                    self.drain_quic_stream(conn, sid)?;
                }
                QuicEvent::Closed { error_code, .. } => {
                    self.events.push_back(H3Event::Closed { error_code });
                }
                QuicEvent::StreamReset { .. }
                | QuicEvent::StreamStopSending { .. }
                | QuicEvent::DatagramReceived(_) => {}
            }
        }
        Ok(self.events.pop_front())
    }

    /// Sends an HTTP/3 client request on a newly opened bidirectional stream,
    /// returning the assigned QUIC `stream_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_request(
        &mut self,
        conn: &mut QuicConnection,
        method: &str,
        path: &str,
        authority: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        fin: bool,
    ) -> Result<u64, QuicError> {
        self.ensure_initialized(conn)?;
        let sid = conn.open_bidi_stream()?;
        let mut hdrs = Vec::with_capacity(4 + extra_headers.len());
        hdrs.push((":method", method));
        hdrs.push((":scheme", "https"));
        hdrs.push((":authority", authority));
        hdrs.push((":path", path));
        for &(k, v) in extra_headers {
            hdrs.push((k, v));
        }
        let qpack = encode_qpack_header_block(&hdrs);
        let mut wire = Vec::with_capacity(qpack.len() + body.len() + 24);
        push_varint(&mut wire, H3_FRAME_HEADERS)?;
        push_varint(&mut wire, qpack.len() as u64)?;
        wire.extend_from_slice(&qpack);
        if !body.is_empty() {
            push_varint(&mut wire, H3_FRAME_DATA)?;
            push_varint(&mut wire, body.len() as u64)?;
            wire.extend_from_slice(body);
        }
        conn.stream_send(sid, &wire, fin)?;
        Ok(sid)
    }

    /// Sends an HTTP/3 server response (`HEADERS` + optional `DATA`) on `stream_id`.
    pub fn send_response(
        &mut self,
        conn: &mut QuicConnection,
        stream_id: u64,
        status: u16,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        fin: bool,
    ) -> Result<(), QuicError> {
        let mut status_buf = [0u8; 3];
        status_buf[0] = b'0' + ((status / 100) % 10) as u8;
        status_buf[1] = b'0' + ((status / 10) % 10) as u8;
        status_buf[2] = b'0' + (status % 10) as u8;
        let status_str = core::str::from_utf8(&status_buf).unwrap_or("200");

        let mut hdrs = Vec::with_capacity(1 + extra_headers.len());
        hdrs.push((":status", status_str));
        for &(k, v) in extra_headers {
            hdrs.push((k, v));
        }
        let qpack = encode_qpack_header_block(&hdrs);
        let mut wire = Vec::with_capacity(qpack.len() + body.len() + 24);
        push_varint(&mut wire, H3_FRAME_HEADERS)?;
        push_varint(&mut wire, qpack.len() as u64)?;
        wire.extend_from_slice(&qpack);
        if !body.is_empty() {
            push_varint(&mut wire, H3_FRAME_DATA)?;
            push_varint(&mut wire, body.len() as u64)?;
            wire.extend_from_slice(body);
        }
        conn.stream_send(stream_id, &wire, fin)?;
        Ok(())
    }

    /// Sends an additional HTTP/3 `DATA` frame chunk on `stream_id`.
    pub fn send_data(
        &mut self,
        conn: &mut QuicConnection,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), QuicError> {
        let mut wire = Vec::with_capacity(data.len() + 10);
        if !data.is_empty() {
            push_varint(&mut wire, H3_FRAME_DATA)?;
            push_varint(&mut wire, data.len() as u64)?;
            wire.extend_from_slice(data);
        }
        conn.stream_send(stream_id, &wire, fin)?;
        Ok(())
    }

    fn drain_quic_stream(
        &mut self,
        conn: &mut QuicConnection,
        stream_id: u64,
    ) -> Result<(), QuicError> {
        let mut tmp = [0u8; 4096];
        let mut read_any = Vec::new();
        let fin = loop {
            match conn.stream_recv(stream_id, &mut tmp) {
                Ok((0, f)) => break f,
                Ok((n, f)) => {
                    read_any.extend_from_slice(&tmp[..n]);
                    if f {
                        break true;
                    }
                }
                Err(_) => return Ok(()),
            }
        };

        if !is_bidi_stream(stream_id) {
            return self.process_uni_bytes(stream_id, &read_any);
        }

        let entry = self.bidi_streams.entry(stream_id).or_default();
        entry.buf.extend_from_slice(&read_any);
        if fin {
            entry.fin_received = true;
        }
        self.parse_bidi_frames(stream_id)
    }

    fn process_uni_bytes(&mut self, stream_id: u64, bytes: &[u8]) -> Result<(), QuicError> {
        let st = self.uni_streams.entry(stream_id).or_default();
        st.buf.extend_from_slice(bytes);
        if st.stream_type.is_none() {
            if let Ok((ty, n)) = decode_varint(&st.buf) {
                st.buf.drain(..n);
                st.stream_type = Some(ty);
                if ty == H3_UNI_CONTROL {
                    self.peer_control_stream = Some(stream_id);
                }
            } else {
                return Ok(());
            }
        }

        match st.stream_type {
            Some(H3_UNI_CONTROL) => {
                while let Ok((fty, n1)) = decode_varint(&st.buf) {
                    let Ok((flen, n2)) = decode_varint(&st.buf[n1..]) else {
                        break;
                    };
                    let hdr_len = n1 + n2;
                    let Ok(flen_u) = usize::try_from(flen) else {
                        return Err(QuicError::H3Error(
                            H3_FRAME_ERROR,
                            "oversized H3 control frame",
                        ));
                    };
                    if st.buf.len() < hdr_len + flen_u {
                        break;
                    }
                    let frame_body: Vec<u8> =
                        st.buf.drain(..hdr_len + flen_u).skip(hdr_len).collect();
                    match fty {
                        H3_FRAME_SETTINGS => {
                            self.peer_settings_received = true;
                        }
                        H3_FRAME_GOAWAY => {
                            let _ = frame_body;
                        }
                        H3_FRAME_DATA | H3_FRAME_HEADERS => {
                            return Err(QuicError::H3Error(
                                H3_FRAME_UNEXPECTED,
                                "DATA/HEADERS on control stream",
                            ));
                        }
                        _ => {} // Ignore unknown/GREASE frames per RFC 9114 §7.2.8.
                    }
                }
            }
            Some(H3_UNI_QPACK_ENCODER | H3_UNI_QPACK_DECODER | H3_UNI_PUSH) | Some(_) => {
                // With QPACK_MAX_TABLE_CAPACITY=0, discard any GREASE/QPACK uni stream bytes.
                st.buf.clear();
            }
            None => {}
        }
        Ok(())
    }

    fn parse_bidi_frames(&mut self, stream_id: u64) -> Result<(), QuicError> {
        let mut emitted_events = Vec::new();
        let mut cleanup = false;
        if let Some(st) = self.bidi_streams.get_mut(&stream_id) {
            while let Ok((fty, n1)) = decode_varint(&st.buf) {
                let Ok((flen, n2)) = decode_varint(&st.buf[n1..]) else {
                    break;
                };
                let hdr_len = n1 + n2;
                let Ok(flen_u) = usize::try_from(flen) else {
                    return Err(QuicError::H3Error(H3_FRAME_ERROR, "oversized H3 frame"));
                };
                if st.buf.len() < hdr_len + flen_u {
                    break;
                }
                let payload: Vec<u8> = st.buf.drain(..hdr_len + flen_u).skip(hdr_len).collect();
                let at_fin = st.fin_received && st.buf.is_empty();

                match fty {
                    H3_FRAME_HEADERS => {
                        let decoded = decode_qpack_header_block(&payload)?;
                        st.headers_seen = true;
                        if self.is_server {
                            let mut method = String::new();
                            let mut path = String::new();
                            let mut scheme = String::new();
                            let mut authority = String::new();
                            let mut headers = Vec::new();
                            for h in decoded {
                                match h.name.as_str() {
                                    ":method" => method = h.value,
                                    ":path" => path = h.value,
                                    ":scheme" => scheme = h.value,
                                    ":authority" => authority = h.value,
                                    _ => headers.push(h),
                                }
                            }
                            if at_fin {
                                st.fin_emitted = true;
                            }
                            emitted_events.push(H3Event::Request {
                                stream_id,
                                method,
                                path,
                                scheme,
                                authority,
                                headers,
                                fin: at_fin,
                            });
                        } else {
                            let mut status = 0u16;
                            let mut headers = Vec::new();
                            for h in decoded {
                                if h.name == ":status" {
                                    status = h.value.parse().unwrap_or(0);
                                } else {
                                    headers.push(h);
                                }
                            }
                            if at_fin {
                                st.fin_emitted = true;
                            }
                            emitted_events.push(H3Event::Response {
                                stream_id,
                                status,
                                headers,
                                fin: at_fin,
                            });
                        }
                    }
                    H3_FRAME_DATA => {
                        if at_fin {
                            st.fin_emitted = true;
                        }
                        emitted_events.push(H3Event::Data {
                            stream_id,
                            data: payload,
                            fin: at_fin,
                        });
                    }
                    _ => {} // Ignore GREASE / extension frames.
                }
            }
            if st.fin_received && st.buf.is_empty() && !st.fin_emitted {
                st.fin_emitted = true;
                emitted_events.push(H3Event::Finished(stream_id));
            }
            if st.fin_emitted {
                cleanup = true;
            }
        }
        if cleanup {
            self.bidi_streams.remove(&stream_id);
        }
        self.events.extend(emitted_events);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RFC 9204 QPACK Static Table (99 entries) + Encoder / Decoder
// ---------------------------------------------------------------------------

/// RFC 9204 Appendix A QPACK static table (`0..=98`).
const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Encodes `headers` as an RFC 9204 QPACK Encoded Field Section (zero dynamic
/// table, using static-table exact matches, static name references, and raw
/// literals).
pub fn encode_qpack_header_block(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    // Required Insert Count = 0, Sign = 0 / Delta Base = 0.
    out.push(0x00);
    out.push(0x00);

    for &(name, value) in headers {
        // 1. Exact static table match (`1 1 T=1 idx(6)`).
        if let Some(idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(n, v)| n == name && v == value)
        {
            encode_prefixed_int(&mut out, 0xC0, 6, idx as u64);
            continue;
        }
        // 2. Static name match + literal value (`0 1 N=0 T=1 idx(4)`).
        if let Some(idx) = QPACK_STATIC_TABLE.iter().position(|&(n, _)| n == name) {
            encode_prefixed_int(&mut out, 0x50, 4, idx as u64);
            encode_qpack_string(&mut out, value.as_bytes(), 7, 0x00);
            continue;
        }
        // 3. Literal name + literal value (`0 0 1 N=0 H=0 name_len(3)`).
        encode_qpack_string(&mut out, name.as_bytes(), 3, 0x20);
        encode_qpack_string(&mut out, value.as_bytes(), 7, 0x00);
    }
    out
}

/// Decodes an RFC 9204 QPACK Encoded Field Section (static-table + literal,
/// supporting both raw and RFC 7541 Huffman-coded strings).
pub fn decode_qpack_header_block(src: &[u8]) -> Result<Vec<H3Header>, QuicError> {
    let mut off = 0usize;
    let (ric, n1) = decode_prefixed_int(src, 8)?;
    off += n1;
    if ric != 0 {
        return Err(QuicError::H3Error(
            QPACK_DECOMPRESSION_FAILED,
            "dynamic QPACK table not permitted when capacity is 0",
        ));
    }
    let (_, n2) = decode_prefixed_int(&src[off..], 7)?;
    off += n2;

    let mut out = Vec::new();
    while off < src.len() {
        if out.len() >= 128 {
            return Err(QuicError::H3Error(
                QPACK_DECOMPRESSION_FAILED,
                "header count exceeds limit",
            ));
        }
        let b = src[off];
        if (b & 0x80) != 0 {
            // Indexed Field Line (`1 T idx(6)`).
            let is_static = (b & 0x40) != 0;
            if !is_static {
                return Err(QuicError::H3Error(
                    QPACK_DECOMPRESSION_FAILED,
                    "dynamic indexed field with capacity 0",
                ));
            }
            let (idx, n) = decode_prefixed_int(&src[off..], 6)?;
            off += n;
            let &(name, val) = QPACK_STATIC_TABLE
                .get(idx as usize)
                .ok_or(QuicError::H3Error(
                    QPACK_DECOMPRESSION_FAILED,
                    "invalid QPACK static index",
                ))?;
            out.push(H3Header::new(name, val));
        } else if (b & 0x40) != 0 {
            // Literal Field Line with Name Reference (`0 1 N T idx(4)`).
            let is_static = (b & 0x10) != 0;
            if !is_static {
                return Err(QuicError::H3Error(
                    QPACK_DECOMPRESSION_FAILED,
                    "dynamic name ref with capacity 0",
                ));
            }
            let (idx, n) = decode_prefixed_int(&src[off..], 4)?;
            off += n;
            let &(name, _) = QPACK_STATIC_TABLE
                .get(idx as usize)
                .ok_or(QuicError::H3Error(
                    QPACK_DECOMPRESSION_FAILED,
                    "invalid QPACK static name index",
                ))?;
            let (val, m) = decode_qpack_string(&src[off..], 7)?;
            off += m;
            out.push(H3Header::new(name, val));
        } else if (b & 0x20) != 0 {
            // Literal Field Line with Literal Name (`0 0 1 N H name_len(3)`).
            let (name, n) = decode_qpack_string(&src[off..], 3)?;
            off += n;
            let (val, m) = decode_qpack_string(&src[off..], 7)?;
            off += m;
            out.push(H3Header::new(name, val));
        } else {
            return Err(QuicError::H3Error(
                QPACK_DECOMPRESSION_FAILED,
                "post-base dynamic QPACK field with capacity 0",
            ));
        }
    }
    Ok(out)
}

fn encode_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn decode_prefixed_int(src: &[u8], prefix_bits: u8) -> Result<(u64, usize), QuicError> {
    let first = *src.first().ok_or(QuicError::H3Error(
        QPACK_DECOMPRESSION_FAILED,
        "truncated QPACK integer",
    ))?;
    let max_prefix = (1u64 << prefix_bits) - 1;
    let mut val = u64::from(first) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut off = 1usize;
    let mut shift = 0u32;
    loop {
        let b = *src.get(off).ok_or(QuicError::H3Error(
            QPACK_DECOMPRESSION_FAILED,
            "truncated QPACK varint continuation",
        ))?;
        off += 1;
        if shift >= 56 {
            return Err(QuicError::H3Error(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK integer overflow",
            ));
        }
        val = val
            .checked_add(u64::from(b & 0x7F) << shift)
            .ok_or(QuicError::H3Error(
                QPACK_DECOMPRESSION_FAILED,
                "QPACK integer overflow",
            ))?;
        if (b & 0x80) == 0 {
            return Ok((val, off));
        }
        shift += 7;
    }
}

fn encode_qpack_string(out: &mut Vec<u8>, bytes: &[u8], prefix_bits: u8, base_mask: u8) {
    encode_prefixed_int(out, base_mask, prefix_bits, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn decode_qpack_string(src: &[u8], prefix_bits: u8) -> Result<(String, usize), QuicError> {
    let first = *src.first().ok_or(QuicError::H3Error(
        QPACK_DECOMPRESSION_FAILED,
        "truncated QPACK string",
    ))?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len_u64, off) = decode_prefixed_int(src, prefix_bits)?;
    let len = usize::try_from(len_u64).map_err(|_| {
        QuicError::H3Error(QPACK_DECOMPRESSION_FAILED, "QPACK string length overflow")
    })?;
    if len > 16_384 || src.len() < off + len {
        return Err(QuicError::H3Error(
            QPACK_DECOMPRESSION_FAILED,
            "truncated QPACK string bytes",
        ));
    }
    let raw = &src[off..off + len];
    let decoded_bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(decoded_bytes).map_err(|_| {
        QuicError::H3Error(QPACK_DECOMPRESSION_FAILED, "non-UTF-8 QPACK header string")
    })?;
    Ok((s, off + len))
}

// ---------------------------------------------------------------------------
// RFC 7541 Appendix B Static Huffman Decoder (used by nghttp3/curl & browsers)
// ---------------------------------------------------------------------------

/// `(code, bit_len)` for ASCII/byte symbols `0..=255` from RFC 7541 Appendix B.
#[rustfmt::skip]
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
    (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
    (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
    (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
    (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
    (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
    (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
    (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
    (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
    (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
    (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
    (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
    (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
    (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
    (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
    (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
    (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),
];

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte string.
pub fn huffman_decode(src: &[u8]) -> Result<Vec<u8>, QuicError> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut nbits: u8 = 0;

    for &byte in src {
        acc = (acc << 8) | u64::from(byte);
        nbits += 8;
        while nbits >= 5 {
            let mut matched = false;
            for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
                if len <= nbits {
                    let top = (acc >> (nbits - len)) & ((1u64 << len) - 1);
                    if top == u64::from(code) {
                        out.push(sym as u8);
                        nbits -= len;
                        acc &= (1u64 << nbits) - 1;
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                if nbits >= 30 {
                    return Err(QuicError::H3Error(
                        QPACK_DECOMPRESSION_FAILED,
                        "invalid Huffman code in QPACK string",
                    ));
                }
                break;
            }
        }
    }

    // RFC 7541 §5.2: remaining padding bits (at most 7) must all be `1`.
    if nbits > 7 || (nbits > 0 && acc != ((1u64 << nbits) - 1)) {
        return Err(QuicError::H3Error(
            QPACK_DECOMPRESSION_FAILED,
            "invalid Huffman padding in QPACK string",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_encode_decode_and_rfc7541_huffman_vectors() {
        let hdrs = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "metal.local:8443"),
            (":path", "/bench/bulk?bytes=16384"),
            ("x-custom", "glommio-metal"),
        ];
        let encoded = encode_qpack_header_block(&hdrs);
        let decoded = decode_qpack_header_block(&encoded).unwrap();
        assert_eq!(decoded.len(), hdrs.len());
        for (h, &(k, v)) in decoded.iter().zip(hdrs.iter()) {
            assert_eq!(h.name, k);
            assert_eq!(h.value, v);
        }

        // RFC 7541 Appendix C.4.1 Huffman vector: "www.example.com"
        let huff_www = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(huffman_decode(&huff_www).unwrap(), b"www.example.com");
    }
}
