//! RFC 9000 §18 QUIC Transport Parameters encoding and decoding.

use alloc::vec::Vec;

use crate::{
    error::{QuicError, TransportErrorCode},
    varint::{decode_varint, push_varint},
    wire::Cid,
};

const TP_ORIGINAL_DEST_CID: u64 = 0x00;
const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const TP_INITIAL_MAX_DATA: u64 = 0x04;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const TP_ACK_DELAY_EXPONENT: u64 = 0x0A;
const TP_MAX_ACK_DELAY: u64 = 0x0B;
const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0C;
const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0E;
const TP_INITIAL_SOURCE_CID: u64 = 0x0F;
const TP_RETRY_SOURCE_CID: u64 = 0x10;
const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

/// RFC 9000 §18 negotiated QUIC transport parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParameters {
    /// Server-only: client's original Destination Connection ID.
    pub original_destination_cid: Option<Cid>,
    /// Maximum idle timeout in milliseconds (`0` disables idle timeout).
    pub max_idle_timeout_ms: u64,
    /// Server-only: 16-byte stateless reset token.
    pub stateless_reset_token: Option<[u8; 16]>,
    /// Maximum UDP payload size accepted by this endpoint (RFC 9000 min `1200`).
    pub max_udp_payload_size: u64,
    /// Initial connection-level receive flow-control limit in bytes.
    pub initial_max_data: u64,
    /// Initial flow-control limit for locally-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_local: u64,
    /// Initial flow-control limit for peer-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Initial flow-control limit for unidirectional streams.
    pub initial_max_stream_data_uni: u64,
    /// Maximum concurrent peer-initiated bidirectional streams.
    pub initial_max_streams_bidi: u64,
    /// Maximum concurrent peer-initiated unidirectional streams.
    pub initial_max_streams_uni: u64,
    /// Exponent used to decode `ACK Delay` field (`0..=20`, default `3`).
    pub ack_delay_exponent: u64,
    /// Maximum time (in ms) the endpoint delays sending an ACK (`< 2^14`, default `25`).
    pub max_ack_delay_ms: u64,
    /// Whether active connection migration is disabled.
    pub disable_active_migration: bool,
    /// Maximum active connection IDs stored (`>= 2`, default `2`).
    pub active_connection_id_limit: u64,
    /// Source Connection ID used by the sender in its first Initial packet.
    pub initial_source_cid: Option<Cid>,
    /// Server-only: Source Connection ID sent in a Retry packet.
    pub retry_source_cid: Option<Cid>,
    /// RFC 9221 maximum `DATAGRAM` frame size (`0` disables datagrams).
    pub max_datagram_frame_size: u64,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_cid: None,
            max_idle_timeout_ms: 30_000,
            stateless_reset_token: None,
            max_udp_payload_size: 1472,
            initial_max_data: 4 * 1024 * 1024,
            initial_max_stream_data_bidi_local: 1024 * 1024,
            initial_max_stream_data_bidi_remote: 1024 * 1024,
            initial_max_stream_data_uni: 256 * 1024,
            initial_max_streams_bidi: 128,
            initial_max_streams_uni: 16,
            ack_delay_exponent: 3,
            max_ack_delay_ms: 25,
            disable_active_migration: true,
            active_connection_id_limit: 4,
            initial_source_cid: None,
            retry_source_cid: None,
            max_datagram_frame_size: 0,
        }
    }
}

impl TransportParameters {
    /// Encodes transport parameters into RFC 9000 §18 wire format (for inclusion
    /// inside TLS 1.3 extension `0x0039`).
    pub fn encode(&self, is_server: bool) -> Result<Vec<u8>, QuicError> {
        let mut out = Vec::with_capacity(128);
        if is_server {
            if let Some(odcid) = self.original_destination_cid {
                push_bytes_param(&mut out, TP_ORIGINAL_DEST_CID, odcid.as_slice())?;
            }
            if let Some(tok) = self.stateless_reset_token {
                push_bytes_param(&mut out, TP_STATELESS_RESET_TOKEN, &tok)?;
            }
            if let Some(rcid) = self.retry_source_cid {
                push_bytes_param(&mut out, TP_RETRY_SOURCE_CID, rcid.as_slice())?;
            }
        }
        if self.max_idle_timeout_ms > 0 {
            push_varint_param(&mut out, TP_MAX_IDLE_TIMEOUT, self.max_idle_timeout_ms)?;
        }
        push_varint_param(&mut out, TP_MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size)?;
        push_varint_param(&mut out, TP_INITIAL_MAX_DATA, self.initial_max_data)?;
        push_varint_param(
            &mut out,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        )?;
        push_varint_param(
            &mut out,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        )?;
        push_varint_param(
            &mut out,
            TP_INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        )?;
        push_varint_param(
            &mut out,
            TP_INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
        )?;
        push_varint_param(
            &mut out,
            TP_INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
        )?;
        if self.ack_delay_exponent != 3 {
            push_varint_param(&mut out, TP_ACK_DELAY_EXPONENT, self.ack_delay_exponent)?;
        }
        if self.max_ack_delay_ms != 25 {
            push_varint_param(&mut out, TP_MAX_ACK_DELAY, self.max_ack_delay_ms)?;
        }
        if self.disable_active_migration {
            push_bytes_param(&mut out, TP_DISABLE_ACTIVE_MIGRATION, &[])?;
        }
        if self.active_connection_id_limit != 2 {
            push_varint_param(
                &mut out,
                TP_ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            )?;
        }
        if let Some(iscid) = self.initial_source_cid {
            push_bytes_param(&mut out, TP_INITIAL_SOURCE_CID, iscid.as_slice())?;
        }
        if self.max_datagram_frame_size > 0 {
            push_varint_param(
                &mut out,
                TP_MAX_DATAGRAM_FRAME_SIZE,
                self.max_datagram_frame_size,
            )?;
        }
        Ok(out)
    }

    /// Decodes RFC 9000 §18 transport parameters from a peer's TLS extension
    /// `0x0039`, enforcing RFC 9000 validity bounds and rejecting duplicates.
    pub fn decode(mut src: &[u8], peer_is_server: bool) -> Result<Self, QuicError> {
        let mut tp = Self {
            max_idle_timeout_ms: 0,
            max_udp_payload_size: 65_527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay_ms: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
            ..Self::default()
        };
        let mut seen_bits = 0u64;

        while !src.is_empty() {
            let (id, n1) = decode_varint(src).map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "truncated transport parameter id",
                )
            })?;
            src = &src[n1..];
            let (len_u64, n2) = decode_varint(src).map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "truncated transport parameter length",
                )
            })?;
            src = &src[n2..];
            let len = usize::try_from(len_u64).map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "transport parameter length overflow",
                )
            })?;
            if src.len() < len {
                return Err(QuicError::Transport(
                    TransportErrorCode::TransportParameterError,
                    "truncated transport parameter value",
                ));
            }
            let val = &src[..len];
            src = &src[len..];

            if id < 64 {
                let bit = 1u64 << id;
                if (seen_bits & bit) != 0 {
                    return Err(QuicError::Transport(
                        TransportErrorCode::TransportParameterError,
                        "duplicate transport parameter",
                    ));
                }
                seen_bits |= bit;
            }

            match id {
                TP_ORIGINAL_DEST_CID => {
                    if !peer_is_server {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "client sent original_destination_connection_id",
                        ));
                    }
                    tp.original_destination_cid = Some(Cid::from_slice(val).map_err(|_| {
                        QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "invalid original_destination_connection_id",
                        )
                    })?);
                }
                TP_MAX_IDLE_TIMEOUT => tp.max_idle_timeout_ms = decode_exact_varint(val)?,
                TP_STATELESS_RESET_TOKEN => {
                    if !peer_is_server || val.len() != 16 {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "invalid stateless_reset_token",
                        ));
                    }
                    let mut tok = [0u8; 16];
                    tok.copy_from_slice(val);
                    tp.stateless_reset_token = Some(tok);
                }
                TP_MAX_UDP_PAYLOAD_SIZE => {
                    let v = decode_exact_varint(val)?;
                    if v < 1200 {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "max_udp_payload_size < 1200",
                        ));
                    }
                    tp.max_udp_payload_size = v;
                }
                TP_INITIAL_MAX_DATA => tp.initial_max_data = decode_exact_varint(val)?,
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    tp.initial_max_stream_data_bidi_local = decode_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    tp.initial_max_stream_data_bidi_remote = decode_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_UNI => {
                    tp.initial_max_stream_data_uni = decode_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAMS_BIDI => {
                    let v = decode_exact_varint(val)?;
                    if v > (1u64 << 60) {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "initial_max_streams_bidi > 2^60",
                        ));
                    }
                    tp.initial_max_streams_bidi = v;
                }
                TP_INITIAL_MAX_STREAMS_UNI => {
                    let v = decode_exact_varint(val)?;
                    if v > (1u64 << 60) {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "initial_max_streams_uni > 2^60",
                        ));
                    }
                    tp.initial_max_streams_uni = v;
                }
                TP_ACK_DELAY_EXPONENT => {
                    let v = decode_exact_varint(val)?;
                    if v > 20 {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "ack_delay_exponent > 20",
                        ));
                    }
                    tp.ack_delay_exponent = v;
                }
                TP_MAX_ACK_DELAY => {
                    let v = decode_exact_varint(val)?;
                    if v >= (1 << 14) {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "max_ack_delay >= 2^14",
                        ));
                    }
                    tp.max_ack_delay_ms = v;
                }
                TP_DISABLE_ACTIVE_MIGRATION => {
                    if !val.is_empty() {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "disable_active_migration must be empty",
                        ));
                    }
                    tp.disable_active_migration = true;
                }
                TP_ACTIVE_CONNECTION_ID_LIMIT => {
                    let v = decode_exact_varint(val)?;
                    if v < 2 {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "active_connection_id_limit < 2",
                        ));
                    }
                    tp.active_connection_id_limit = v;
                }
                TP_INITIAL_SOURCE_CID => {
                    tp.initial_source_cid = Some(Cid::from_slice(val).map_err(|_| {
                        QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "invalid initial_source_connection_id",
                        )
                    })?);
                }
                TP_RETRY_SOURCE_CID => {
                    if !peer_is_server {
                        return Err(QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "client sent retry_source_connection_id",
                        ));
                    }
                    tp.retry_source_cid = Some(Cid::from_slice(val).map_err(|_| {
                        QuicError::Transport(
                            TransportErrorCode::TransportParameterError,
                            "invalid retry_source_connection_id",
                        )
                    })?);
                }
                TP_MAX_DATAGRAM_FRAME_SIZE => {
                    tp.max_datagram_frame_size = decode_exact_varint(val)?;
                }
                // Unknown / GREASE / extension transport parameters must be ignored (RFC 9000 §18.1).
                _ => {}
            }
        }
        Ok(tp)
    }
}

fn push_bytes_param(out: &mut Vec<u8>, id: u64, val: &[u8]) -> Result<(), QuicError> {
    push_varint(out, id)?;
    push_varint(out, val.len() as u64)?;
    out.extend_from_slice(val);
    Ok(())
}

fn push_varint_param(out: &mut Vec<u8>, id: u64, val: u64) -> Result<(), QuicError> {
    let mut tmp = [0u8; 8];
    let n = crate::varint::encode_varint(val, &mut tmp)?;
    push_bytes_param(out, id, &tmp[..n])
}

fn decode_exact_varint(val: &[u8]) -> Result<u64, QuicError> {
    let (v, n) = decode_varint(val).map_err(|_| {
        QuicError::Transport(
            TransportErrorCode::TransportParameterError,
            "invalid integer transport parameter",
        )
    })?;
    if n != val.len() {
        return Err(QuicError::Transport(
            TransportErrorCode::TransportParameterError,
            "trailing bytes in integer transport parameter",
        ));
    }
    Ok(v)
}
