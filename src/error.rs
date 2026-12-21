//! Error types and RFC 9000 §20.1 QUIC transport error codes.

use core::fmt;

/// RFC 9000 §20.1 QUIC transport error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorCode {
    /// `0x00`: An endpoint uses this with `CONNECTION_CLOSE` to signal an abrupt
    /// connection closure with no error.
    NoError,
    /// `0x01`: The endpoint encountered an internal error and cannot continue.
    InternalError,
    /// `0x02`: The server refused to accept a new connection.
    ConnectionRefused,
    /// `0x03`: An endpoint received more data than it permitted in its advertised
    /// data limits.
    FlowControlError,
    /// `0x04`: An endpoint received a frame for a stream identifier that exceeded
    /// its advertised stream limit.
    StreamLimitError,
    /// `0x05`: An endpoint received a frame for a stream that was not in a state
    /// that permitted that frame.
    StreamStateError,
    /// `0x06`: A `STREAM` or `RESET_STREAM` frame violated the final size.
    FinalSizeError,
    /// `0x07`: An endpoint received a frame that was badly formatted.
    FrameEncodingError,
    /// `0x08`: An endpoint received transport parameters that were badly formatted
    /// or violated RFC 9000 constraints.
    TransportParameterError,
    /// `0x09`: The number of connection IDs provided exceeded `active_connection_id_limit`.
    ConnectionIdLimitError,
    /// `0x0A`: An endpoint detected a generic QUIC protocol violation.
    ProtocolViolation,
    /// `0x0B`: A server received a client Initial containing an invalid Token field.
    InvalidToken,
    /// `0x0C`: The application or application protocol caused the connection to close.
    ApplicationError,
    /// `0x0D`: Received `CRYPTO` data exceeded the endpoint's reassembly buffer limit.
    CryptoBufferExceeded,
    /// `0x0E`: An endpoint detected errors in performing key updates.
    KeyUpdateError,
    /// `0x0F`: An endpoint reached the confidentiality or integrity limit for the AEAD.
    AeadLimitReached,
    /// `0x100..=0x1FF`: TLS alert description carried inside QUIC `CRYPTO_ERROR`.
    CryptoError(u8),
}

impl TransportErrorCode {
    /// Returns the wire-encoded 62-bit QUIC error code.
    #[inline]
    pub const fn code(self) -> u64 {
        match self {
            Self::NoError => 0x00,
            Self::InternalError => 0x01,
            Self::ConnectionRefused => 0x02,
            Self::FlowControlError => 0x03,
            Self::StreamLimitError => 0x04,
            Self::StreamStateError => 0x05,
            Self::FinalSizeError => 0x06,
            Self::FrameEncodingError => 0x07,
            Self::TransportParameterError => 0x08,
            Self::ConnectionIdLimitError => 0x09,
            Self::ProtocolViolation => 0x0A,
            Self::InvalidToken => 0x0B,
            Self::ApplicationError => 0x0C,
            Self::CryptoBufferExceeded => 0x0D,
            Self::KeyUpdateError => 0x0E,
            Self::AeadLimitReached => 0x0F,
            Self::CryptoError(alert) => 0x100 | (alert as u64),
        }
    }

    /// Decodes a wire-encoded transport error code, mapping unknown values to
    /// [`Self::ProtocolViolation`].
    #[inline]
    pub const fn from_code(code: u64) -> Self {
        match code {
            0x00 => Self::NoError,
            0x01 => Self::InternalError,
            0x02 => Self::ConnectionRefused,
            0x03 => Self::FlowControlError,
            0x04 => Self::StreamLimitError,
            0x05 => Self::StreamStateError,
            0x06 => Self::FinalSizeError,
            0x07 => Self::FrameEncodingError,
            0x08 => Self::TransportParameterError,
            0x09 => Self::ConnectionIdLimitError,
            0x0A => Self::ProtocolViolation,
            0x0B => Self::InvalidToken,
            0x0C => Self::ApplicationError,
            0x0D => Self::CryptoBufferExceeded,
            0x0E => Self::KeyUpdateError,
            0x0F => Self::AeadLimitReached,
            0x100..=0x1FF => Self::CryptoError((code & 0xFF) as u8),
            _ => Self::ProtocolViolation,
        }
    }
}

impl fmt::Display for TransportErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CryptoError(alert) => write!(f, "CRYPTO_ERROR(0x{alert:02x})"),
            other => write!(f, "{other:?}(0x{:02x})", other.code()),
        }
    }
}

/// Errors produced by `quic-core` codecs, crypto, TLS 1.3 handshake, and state machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicError {
    /// Input buffer ended before the expected field completed.
    UnexpectedEof,
    /// Output buffer was too small to encode the requested packet or frame.
    BufferTooShort,
    /// Variable-length integer exceeded `2^62 - 1`.
    VarIntOverflow,
    /// Packet header or frame syntax violated RFC 9000.
    Transport(TransportErrorCode, &'static str),
    /// Packet authentication or header-protection removal failed (packet should be discarded).
    CryptoFail,
    /// Unsupported QUIC version received in a Long Header packet.
    UnsupportedVersion(u32),
    /// Connection table or resource limit reached.
    LimitExceeded(&'static str),
    /// Operation attempted on a closed or unknown stream or connection.
    InvalidState(&'static str),
    /// HTTP/3 or QPACK protocol error (RFC 9114 §8.1 error code).
    #[cfg(feature = "h3")]
    H3Error(u64, &'static str),
}

impl fmt::Display for QuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of QUIC buffer"),
            Self::BufferTooShort => f.write_str("output buffer too short"),
            Self::VarIntOverflow => f.write_str("QUIC variable-length integer overflow"),
            Self::Transport(code, msg) => write!(f, "QUIC transport error {code}: {msg}"),
            Self::CryptoFail => f.write_str("QUIC packet protection / AEAD failure"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported QUIC version 0x{v:08x}"),
            Self::LimitExceeded(msg) => write!(f, "QUIC resource limit exceeded: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid QUIC state: {msg}"),
            #[cfg(feature = "h3")]
            Self::H3Error(code, msg) => write!(f, "HTTP/3 error 0x{code:03x}: {msg}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for QuicError {}
