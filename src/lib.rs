//! # `quic-core`
//!
//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, sans-IO
//! **QUIC v1 (RFC 9000 / 9001 / 9002)** and **HTTP/3 (RFC 9114 / 9204)**
//! protocol core.
//!
//! ## Key Properties
//!
//! - **Zero OS dependencies:** No sockets, no threads, no `std::time`. Callers
//!   pass monotonic microsecond timestamps (`u64`) and UDP datagram buffers.
//! - **Pluggable hardware crypto ([`QuicCryptoProvider`]):** Built-in pure-Rust
//!   constant-time software defaults ([`SoftQuicCryptoProvider`]), while
//!   bare-metal drivers (`glommio-metal-drivers`) plug in hardware AES-NI /
//!   PCLMULQDQ / AVX2 / SHA-NI (`x86_64`) and ARMv8 AES / PMULL / SHA2
//!   (`aarch64`) kernels without C dependencies.
//! - **Per-core RSS Connection ID routing:** [`Cid::encode_rss`] /
//!   [`Cid::decode_rss`] embed `(core_id, conn_slot)` into server Connection IDs
//!   for lock-free thread-per-core steering.
//! - **RFC 9002 + RFC 9438 CUBIC:** Pure integer CUBIC congestion control,
//!   burst pacing, packet/time-threshold loss detection, and PTO probes.
//! - **RFC 9114 HTTP/3 + Static QPACK (`h3` feature):** Zero dynamic table
//!   head-of-line blocking with full RFC 7541 Appendix B Huffman decoding for
//!   real-world `curl --http3` / browser interoperability.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod connection;
pub mod crypto;
pub mod endpoint;
pub mod error;
pub mod frame;
#[cfg(feature = "h3")]
pub mod h3;
pub mod recovery;
pub mod stream;
pub mod tls13;
pub mod transport_params;
pub mod varint;
pub mod wire;

pub use crate::{
    connection::{DEFAULT_MAX_TX_DATAGRAM, QuicConfig, QuicConnection, QuicEvent},
    crypto::{
        AEAD_TAG_LEN, DirectionalPacketKeys, PacketKeyPair, QUIC_V1_INITIAL_SALT, QuicAeadKey,
        QuicCipherSuite, QuicCryptoProvider, QuicHeaderProtectionKey, SoftQuicCryptoProvider,
        compute_retry_integrity_tag, derive_initial_keys, derive_next_key_update_secret,
    },
    endpoint::{ConnId, PeerAddr, QuicEndpoint},
    error::{QuicError, TransportErrorCode},
    frame::{AckFrame, AckRange, Frame, decode_frame, encode_frame},
    recovery::{CubicController, Pacer, RecoveryState, RttEstimator},
    stream::{QuicStream, RecvStreamBuf, SendStreamBuf, is_bidi_stream, is_client_stream},
    tls13::{
        Ed25519LeafCertVerifier, Ed25519TlsSigner, Tls13CertVerifier, Tls13Handshake, Tls13Output,
        Tls13Signer, TrafficSecrets,
    },
    transport_params::TransportParameters,
    varint::{MAX_VARINT, decode_varint, encode_varint, push_varint, varint_len},
    wire::{
        Cid, DEFAULT_SERVER_CID_LEN, LongPacketType, MAX_CID_LEN, MIN_INITIAL_DATAGRAM_LEN,
        PacketNumberSpace, QUIC_VERSION_1, RawPacketHeader, parse_raw_header,
    },
};

#[cfg(feature = "h3")]
pub use crate::h3::{
    H3_ALPN, H3Connection, H3Event, H3Header, decode_qpack_header_block, encode_qpack_header_block,
    huffman_decode,
};
