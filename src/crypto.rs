//! RFC 9001 QUIC packet protection, header protection, HKDF-SHA256 key
//! derivation, Retry Integrity Tag, and pluggable [`QuicCryptoProvider`].
//!
//! Includes a pure-Rust `#![forbid(unsafe_code)]`, `#![no_std]` constant-time
//! software fallback provider ([`SoftQuicCryptoProvider`]) so `quic-core` works
//! out of the box everywhere while allowing hardware backends (such as
//! `glommio-metal-drivers`'s AES-NI/PCLMULQDQ/AVX2/SHA-NI and ARMv8 Crypto
//! kernels) to accelerate every QUIC packet transparently.

use alloc::boxed::Box;
use core::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use zeroize::Zeroize as _;

use crate::{
    error::QuicError,
    varint::encode_varint_2,
    wire::{
        Cid, LongPacketType, decode_pn, read_truncated_pn, write_long_header_prefix, write_pn,
        write_short_header_prefix,
    },
};

/// AEAD authentication tag length for both AES-128-GCM and ChaCha20-Poly1305.
pub const AEAD_TAG_LEN: usize = 16;

/// QUIC v1 Initial salt per RFC 9001 §5.2.
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v1 Retry Integrity Tag AES-128-GCM key per RFC 9001 §5.8.
pub const QUIC_V1_RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// QUIC v1 Retry Integrity Tag AES-128-GCM nonce per RFC 9001 §5.8.
pub const QUIC_V1_RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Supported TLS 1.3 / QUIC v1 cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum QuicCipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`) — mandatory for QUIC Initial packets.
    Aes128GcmSha256 = 0x1301,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    ChaCha20Poly1305Sha256 = 0x1303,
}

impl QuicCipherSuite {
    /// Decodes a 2-byte TLS 1.3 cipher suite ID.
    #[inline]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Returns the AEAD key length in bytes (`16` for AES-128-GCM, `32` for ChaCha20).
    #[inline]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

/// Pluggable AEAD packet key (AES-128-GCM or ChaCha20-Poly1305) backed by
/// either software or hardware SIMD instructions.
pub trait QuicAeadKey: Send + Sync {
    /// Encrypts `buf` in place and returns the 16-byte authentication tag.
    fn encrypt_in_place_detached(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16];

    /// Verifies `tag` in constant time and decrypts `buf` in place if authentic.
    ///
    /// Must return `false` without mutating `buf` on authentication failure.
    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> bool;
}

/// Pluggable RFC 9001 §5.4 Header Protection mask generator.
pub trait QuicHeaderProtectionKey: Send + Sync {
    /// Produces the 5-byte RFC 9001 §5.4 header protection mask from a 16-byte
    /// encrypted-payload sample.
    fn mask(&self, sample: &[u8; 16]) -> [u8; 5];
}

/// Runtime-pluggable cryptography provider for `quic-core`.
///
/// Bare-metal drivers (such as `glommio-metal-drivers`) implement this trait
/// over hardware AES-NI/PCLMULQDQ/AVX2/SHA-NI (`x86_64`) and ARMv8
/// AES/PMULL/SHA2 (`aarch64`) kernels while [`SoftQuicCryptoProvider`] provides
/// a pure-Rust `#![forbid(unsafe_code)]` fallback everywhere.
pub trait QuicCryptoProvider: Send + Sync {
    /// Preferred cipher suite ordering for server selection (put
    /// [`QuicCipherSuite::Aes128GcmSha256`] first when hardware AES+CLMUL is
    /// available).
    fn preferred_suites(&self) -> &[QuicCipherSuite] {
        &[
            QuicCipherSuite::Aes128GcmSha256,
            QuicCipherSuite::ChaCha20Poly1305Sha256,
        ]
    }

    /// Computes `SHA-256(data)`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// Computes `HMAC-SHA256(key, first || second)`.
    fn hmac_sha256(&self, key: &[u8], first: &[u8], second: &[u8]) -> [u8; 32];

    /// Constructs a packet AEAD key for `suite` (`key.len() == suite.key_len()`).
    fn aead_key(&self, suite: QuicCipherSuite, key: &[u8]) -> Box<dyn QuicAeadKey>;

    /// Constructs a Header Protection key for `suite` (`hp_key.len() == suite.key_len()`).
    fn hp_key(&self, suite: QuicCipherSuite, hp_key: &[u8]) -> Box<dyn QuicHeaderProtectionKey>;

    /// Fills `dst` with cryptographically strong random bytes.
    fn fill_random(&self, dst: &mut [u8]);
}

/// Directional QUIC packet protection keys (`AEAD + IV + Header Protection`).
pub struct DirectionalPacketKeys {
    aead: Box<dyn QuicAeadKey>,
    hp: Box<dyn QuicHeaderProtectionKey>,
    iv: [u8; 12],
}

impl fmt::Debug for DirectionalPacketKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectionalPacketKeys")
            .finish_non_exhaustive()
    }
}

impl Drop for DirectionalPacketKeys {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl DirectionalPacketKeys {
    /// Derives RFC 9001 §5.1 packet key, IV, and header protection key from a
    /// 32-byte traffic secret.
    pub fn from_secret(
        provider: &dyn QuicCryptoProvider,
        suite: QuicCipherSuite,
        secret: &[u8; 32],
    ) -> Self {
        let mut key_buf = [0u8; 32];
        let mut hp_buf = [0u8; 32];
        let mut iv = [0u8; 12];
        let klen = suite.key_len();
        hkdf_expand_label(provider, secret, b"quic key", b"", &mut key_buf[..klen]);
        hkdf_expand_label(provider, secret, b"quic iv", b"", &mut iv);
        hkdf_expand_label(provider, secret, b"quic hp", b"", &mut hp_buf[..klen]);
        let aead = provider.aead_key(suite, &key_buf[..klen]);
        let hp = provider.hp_key(suite, &hp_buf[..klen]);
        key_buf.zeroize();
        hp_buf.zeroize();
        Self { aead, hp, iv }
    }

    /// Derives updated 1-RTT packet AEAD key + IV (keeping existing header
    /// protection key unchanged per RFC 9001 §6.1).
    pub fn from_updated_secret(
        provider: &dyn QuicCryptoProvider,
        suite: QuicCipherSuite,
        new_secret: &[u8; 32],
        hp_secret_for_hp: &[u8; 32],
    ) -> Self {
        let mut key_buf = [0u8; 32];
        let mut hp_buf = [0u8; 32];
        let mut iv = [0u8; 12];
        let klen = suite.key_len();
        hkdf_expand_label(provider, new_secret, b"quic key", b"", &mut key_buf[..klen]);
        hkdf_expand_label(provider, new_secret, b"quic iv", b"", &mut iv);
        hkdf_expand_label(
            provider,
            hp_secret_for_hp,
            b"quic hp",
            b"",
            &mut hp_buf[..klen],
        );
        let aead = provider.aead_key(suite, &key_buf[..klen]);
        let hp = provider.hp_key(suite, &hp_buf[..klen]);
        key_buf.zeroize();
        hp_buf.zeroize();
        Self { aead, hp, iv }
    }

    #[inline]
    fn make_nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let pn_be = pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        nonce
    }

    /// Encrypts `payload_buf[..payload_len]` in place inside `pkt`, appends the
    /// 16-byte AEAD tag, and applies RFC 9001 §5.4 header protection.
    ///
    /// `pkt[..pn_offset + pn_len]` must already contain the unprotected header
    /// and packet number (with `Length` already filled for Long Headers).
    pub fn protect_in_place(
        &self,
        pkt: &mut [u8],
        pn_offset: usize,
        pn_len: usize,
        pn: u64,
        plaintext_len: usize,
        is_long: bool,
    ) -> Result<usize, QuicError> {
        let payload_start = pn_offset + pn_len;
        let tag_start = payload_start + plaintext_len;
        let total_len = tag_start + AEAD_TAG_LEN;
        if pkt.len() < total_len {
            return Err(QuicError::BufferTooShort);
        }
        // RFC 9001 §5.4.2: header protection sample starts at `pn_offset + 4`
        // and requires 16 ciphertext+tag bytes.
        let sample_start = pn_offset + 4;
        if sample_start + 16 > total_len {
            return Err(QuicError::BufferTooShort);
        }

        let nonce = self.make_nonce(pn);
        let (header, rest) = pkt[..total_len].split_at_mut(payload_start);
        let (payload, tag_slot) = rest.split_at_mut(plaintext_len);
        let tag = self.aead.encrypt_in_place_detached(&nonce, header, payload);
        tag_slot.copy_from_slice(&tag);

        let mut sample = [0u8; 16];
        sample.copy_from_slice(&pkt[sample_start..sample_start + 16]);
        let mask = self.hp.mask(&sample);
        pkt[0] ^= mask[0] & if is_long { 0x0F } else { 0x1F };
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        Ok(total_len)
    }

    /// Removes RFC 9001 §5.4 header protection, reconstructs the full 62-bit
    /// packet number, and verifies/decrypts the payload in place.
    ///
    /// Returns `(pn, key_phase, payload_start, plaintext_len)`.
    pub fn unprotect_in_place(
        &self,
        pkt: &mut [u8],
        pn_offset: usize,
        largest_pn: Option<u64>,
        is_long: bool,
    ) -> Result<(u64, bool, usize, usize), QuicError> {
        let sample_start = pn_offset.checked_add(4).ok_or(QuicError::CryptoFail)?;
        if pkt.len() < sample_start + 16 {
            return Err(QuicError::CryptoFail);
        }
        let mut sample = [0u8; 16];
        sample.copy_from_slice(&pkt[sample_start..sample_start + 16]);
        let mask = self.hp.mask(&sample);

        let orig_first = pkt[0];
        let unmasked_first = orig_first ^ (mask[0] & if is_long { 0x0F } else { 0x1F });
        let pn_len = usize::from((unmasked_first & 0x03) + 1);
        let payload_start = pn_offset + pn_len;
        if pkt.len() < payload_start + AEAD_TAG_LEN {
            return Err(QuicError::CryptoFail);
        }

        // Unmask header + PN bytes into place.
        pkt[0] = unmasked_first;
        let mut orig_pn = [0u8; 4];
        orig_pn[..pn_len].copy_from_slice(&pkt[pn_offset..pn_offset + pn_len]);
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }

        let truncated_pn = read_truncated_pn(&pkt[pn_offset..], pn_len)?;
        let pn = decode_pn(largest_pn, truncated_pn, pn_len);
        let nonce = self.make_nonce(pn);

        let ct_len = pkt.len() - payload_start - AEAD_TAG_LEN;
        let (header, rest) = pkt.split_at_mut(payload_start);
        let (ct, tag_slice) = rest.split_at_mut(ct_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);

        if !self
            .aead
            .decrypt_in_place_detached(&nonce, header, ct, &tag)
        {
            // Restore protected header bytes so caller can retry with next key phase.
            pkt[0] = orig_first;
            pkt[pn_offset..pn_offset + pn_len].copy_from_slice(&orig_pn[..pn_len]);
            return Err(QuicError::CryptoFail);
        }

        // RFC 9000 §17.2 / §17.3: reserved bits MUST be 0 after header protection removal.
        let reserved_mask = if is_long { 0x0C } else { 0x18 };
        if (unmasked_first & reserved_mask) != 0 {
            return Err(QuicError::Transport(
                crate::error::TransportErrorCode::ProtocolViolation,
                "non-zero reserved header bits",
            ));
        }

        let key_phase = !is_long && ((unmasked_first & 0x04) != 0);
        Ok((pn, key_phase, payload_start, ct_len))
    }
}

/// Bidirectional packet protection key pair for one QUIC encryption level.
#[derive(Debug)]
pub struct PacketKeyPair {
    /// Keys used to encrypt outbound packets.
    pub tx: DirectionalPacketKeys,
    /// Keys used to decrypt inbound packets.
    pub rx: DirectionalPacketKeys,
}

/// Derives RFC 9001 §5.2 Initial client/server packet protection keys from the
/// client's original Destination Connection ID.
pub fn derive_initial_keys(
    provider: &dyn QuicCryptoProvider,
    client_dcid: Cid,
    is_server: bool,
) -> PacketKeyPair {
    let initial_secret = hkdf_extract(provider, &QUIC_V1_INITIAL_SALT, client_dcid.as_slice());
    let mut client_in = [0u8; 32];
    let mut server_in = [0u8; 32];
    hkdf_expand_label(provider, &initial_secret, b"client in", b"", &mut client_in);
    hkdf_expand_label(provider, &initial_secret, b"server in", b"", &mut server_in);

    let (tx_sec, rx_sec) = if is_server {
        (&server_in, &client_in)
    } else {
        (&client_in, &server_in)
    };
    let pair = PacketKeyPair {
        tx: DirectionalPacketKeys::from_secret(provider, QuicCipherSuite::Aes128GcmSha256, tx_sec),
        rx: DirectionalPacketKeys::from_secret(provider, QuicCipherSuite::Aes128GcmSha256, rx_sec),
    };
    client_in.zeroize();
    server_in.zeroize();
    pair
}

/// Derives the next 1-RTT traffic secret via `HKDF-Expand-Label(secret, "quic ku", "", 32)`
/// per RFC 9001 §6.1.
pub fn derive_next_key_update_secret(
    provider: &dyn QuicCryptoProvider,
    current_secret: &[u8; 32],
) -> [u8; 32] {
    let mut next = [0u8; 32];
    hkdf_expand_label(provider, current_secret, b"quic ku", b"", &mut next);
    next
}

/// Computes the 16-byte RFC 9001 §5.8 Retry Integrity Tag for a Retry packet.
pub fn compute_retry_integrity_tag(
    provider: &dyn QuicCryptoProvider,
    orig_dcid: Cid,
    retry_without_tag: &[u8],
) -> [u8; 16] {
    let mut pseudo = alloc::vec::Vec::with_capacity(1 + orig_dcid.len() + retry_without_tag.len());
    pseudo.push(orig_dcid.len() as u8);
    pseudo.extend_from_slice(orig_dcid.as_slice());
    pseudo.extend_from_slice(retry_without_tag);
    let aead = provider.aead_key(QuicCipherSuite::Aes128GcmSha256, &QUIC_V1_RETRY_KEY);
    aead.encrypt_in_place_detached(&QUIC_V1_RETRY_NONCE, &pseudo, &mut [])
}

/// Helper that writes a complete protected Long Header packet (`Initial` or
/// `Handshake`) into `dst`, returning total bytes written.
#[allow(clippy::too_many_arguments)]
pub fn build_long_packet(
    keys: &DirectionalPacketKeys,
    ty: LongPacketType,
    dcid: Cid,
    scid: Cid,
    token: &[u8],
    pn: u64,
    pn_len: usize,
    payload: &[u8],
    min_total_len: usize,
    dst: &mut [u8],
) -> Result<usize, QuicError> {
    let (len_off, pn_off) = write_long_header_prefix(dst, ty, dcid, scid, token, pn_len)?;
    let payload_off = pn_off + pn_len;
    // RFC 9001 §5.4.2 requires at least `4 - pn_len` payload bytes so the HP sample fits.
    let min_hp_payload = 4usize.saturating_sub(pn_len);
    let target_payload = payload.len().max(min_hp_payload);
    let min_for_datagram = min_total_len.saturating_sub(payload_off + AEAD_TAG_LEN);
    let padded_payload_len = target_payload.max(min_for_datagram);
    let total_len = payload_off + padded_payload_len + AEAD_TAG_LEN;
    if dst.len() < total_len {
        return Err(QuicError::BufferTooShort);
    }

    // Backpatch 2-byte `Length` = `pn_len + padded_payload_len + AEAD_TAG_LEN`.
    let quic_len = (pn_len + padded_payload_len + AEAD_TAG_LEN) as u64;
    encode_varint_2(quic_len, &mut dst[len_off..])?;
    write_pn(pn, pn_len, &mut dst[pn_off..])?;
    dst[payload_off..payload_off + payload.len()].copy_from_slice(payload);
    if padded_payload_len > payload.len() {
        dst[payload_off + payload.len()..payload_off + padded_payload_len].fill(0);
    }
    keys.protect_in_place(dst, pn_off, pn_len, pn, padded_payload_len, true)
}

/// Helper that writes a complete protected 1-RTT Short Header packet into `dst`,
/// returning total bytes written.
#[allow(clippy::too_many_arguments)]
pub fn build_short_packet(
    keys: &DirectionalPacketKeys,
    dcid: Cid,
    spin_bit: bool,
    key_phase: bool,
    pn: u64,
    pn_len: usize,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, QuicError> {
    let pn_off = write_short_header_prefix(dst, dcid, spin_bit, key_phase, pn_len)?;
    let payload_off = pn_off + pn_len;
    let min_hp_payload = 4usize.saturating_sub(pn_len);
    let padded_payload_len = payload.len().max(min_hp_payload);
    let total_len = payload_off + padded_payload_len + AEAD_TAG_LEN;
    if dst.len() < total_len {
        return Err(QuicError::BufferTooShort);
    }
    write_pn(pn, pn_len, &mut dst[pn_off..])?;
    dst[payload_off..payload_off + payload.len()].copy_from_slice(payload);
    if padded_payload_len > payload.len() {
        dst[payload_off + payload.len()..payload_off + padded_payload_len].fill(0);
    }
    keys.protect_in_place(dst, pn_off, pn_len, pn, padded_payload_len, false)
}

// ---------------------------------------------------------------------------
// RFC 5869 HKDF-SHA256 & RFC 8446 §7.1 HKDF-Expand-Label
// ---------------------------------------------------------------------------

/// RFC 5869 `HKDF-Extract(salt, ikm)` using SHA-256.
#[inline]
pub fn hkdf_extract(provider: &dyn QuicCryptoProvider, salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    provider.hmac_sha256(s, ikm, &[])
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` for SHA-256
/// (`out.len() <= 32`).
pub fn hkdf_expand_label(
    provider: &dyn QuicCryptoProvider,
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    debug_assert!(out.len() <= 32);
    // HkdfLabel = uint16 length || opaque label<7..255> ("tls13 " + label) || opaque context<0..255> || 0x01
    let mut info = [0u8; 2 + 1 + 6 + 64 + 1 + 64 + 1];
    let mut off = 0usize;
    let len16 = (out.len() as u16).to_be_bytes();
    info[off..off + 2].copy_from_slice(&len16);
    off += 2;
    let full_label_len = 6 + label.len();
    info[off] = full_label_len as u8;
    off += 1;
    info[off..off + 6].copy_from_slice(b"tls13 ");
    off += 6;
    info[off..off + label.len()].copy_from_slice(label);
    off += label.len();
    info[off] = context.len() as u8;
    off += 1;
    info[off..off + context.len()].copy_from_slice(context);
    off += context.len();
    info[off] = 0x01;
    off += 1;

    let mut okm = provider.hmac_sha256(secret, &info[..off], &[]);
    out.copy_from_slice(&okm[..out.len()]);
    okm.zeroize();
}

/// Constant-time byte-slice equality check (`a.len() == b.len()`).
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

// ---------------------------------------------------------------------------
// Built-in pure-Rust `#![forbid(unsafe_code)]` constant-time software provider
// ---------------------------------------------------------------------------

/// Built-in pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, constant-time
/// software [`QuicCryptoProvider`] (zero C dependencies, works on all targets).
#[derive(Debug)]
pub struct SoftQuicCryptoProvider {
    rng_key: [AtomicU64; 4],
    rng_ctr: AtomicU64,
}

impl SoftQuicCryptoProvider {
    /// Creates a software provider seeded with `seed` (callers should mix in
    /// hardware entropy such as `VirtioRng`/`RDRAND`/OS CSPRNG in production).
    pub fn new(seed: &[u8]) -> Self {
        let digest = sha256_soft(seed);
        let rng_key = [
            AtomicU64::new(u64::from_le_bytes(digest[0..8].try_into().unwrap())),
            AtomicU64::new(u64::from_le_bytes(digest[8..16].try_into().unwrap())),
            AtomicU64::new(u64::from_le_bytes(digest[16..24].try_into().unwrap())),
            AtomicU64::new(u64::from_le_bytes(digest[24..32].try_into().unwrap())),
        ];
        Self {
            rng_key,
            rng_ctr: AtomicU64::new(1),
        }
    }
}

impl QuicCryptoProvider for SoftQuicCryptoProvider {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha256_soft(data)
    }

    fn hmac_sha256(&self, key: &[u8], first: &[u8], second: &[u8]) -> [u8; 32] {
        hmac_sha256_soft(key, first, second)
    }

    fn aead_key(&self, suite: QuicCipherSuite, key: &[u8]) -> Box<dyn QuicAeadKey> {
        match suite {
            QuicCipherSuite::Aes128GcmSha256 => {
                let k: [u8; 16] = key.try_into().expect("16-byte AES-128 key");
                Box::new(SoftAes128Gcm::new(&k))
            }
            QuicCipherSuite::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = key.try_into().expect("32-byte ChaCha20 key");
                Box::new(SoftChaCha20Poly1305::new(&k))
            }
        }
    }

    fn hp_key(&self, suite: QuicCipherSuite, hp_key: &[u8]) -> Box<dyn QuicHeaderProtectionKey> {
        match suite {
            QuicCipherSuite::Aes128GcmSha256 => {
                let k: [u8; 16] = hp_key.try_into().expect("16-byte AES-128 HP key");
                Box::new(SoftAes128Hp::new(&k))
            }
            QuicCipherSuite::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = hp_key.try_into().expect("32-byte ChaCha20 HP key");
                Box::new(SoftChaCha20Hp::new(&k))
            }
        }
    }

    fn fill_random(&self, dst: &mut [u8]) {
        let mut key = [0u8; 32];
        for (i, w) in self.rng_key.iter().enumerate() {
            key[i * 8..(i + 1) * 8].copy_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
        }
        let blocks = dst.len().div_ceil(32) as u64;
        let base = self.rng_ctr.fetch_add(blocks, Ordering::Relaxed);
        for (idx, chunk) in dst.chunks_mut(32).enumerate() {
            let mut input = [0u8; 48];
            input[..8].copy_from_slice(b"quic-rng");
            input[8..40].copy_from_slice(&key);
            input[40..48].copy_from_slice(&base.wrapping_add(idx as u64).to_le_bytes());
            let mut blk = sha256_soft(&input);
            chunk.copy_from_slice(&blk[..chunk.len()]);
            blk.zeroize();
        }
        key.zeroize();
    }
}

// --- Pure-Rust SHA-256 & HMAC-SHA256 ---

const SHA256_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[derive(Clone)]
struct Sha256Soft {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256Soft {
    const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                sha256_compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for c in chunks {
            sha256_compress(&mut self.state, c);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            sha256_compress(&mut self.state, &blk);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let final_blk = self.buf;
        sha256_compress(&mut self.state, &final_blk);
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn sha256_soft(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256Soft::new();
    h.update(data);
    h.finalize()
}

fn hmac_sha256_soft(key: &[u8], first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&sha256_soft(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= kb[i];
        opad[i] ^= kb[i];
    }
    let mut inner = Sha256Soft::new();
    inner.update(&ipad);
    inner.update(first);
    inner.update(second);
    let inner_hash = inner.finalize();

    let mut outer = Sha256Soft::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    kb.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer.finalize()
}

// --- Pure-Rust constant-time tableless AES-128 + GCM + ECB HP ---

#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
const fn aes_sbox_ct(x: u8) -> u8 {
    let x2 = gf256_mul(x, x);
    let x3 = gf256_mul(x2, x);
    let x6 = gf256_mul(x3, x3);
    let x12 = gf256_mul(x6, x6);
    let x15 = gf256_mul(x12, x3);
    let x30 = gf256_mul(x15, x15);
    let x60 = gf256_mul(x30, x30);
    let x120 = gf256_mul(x60, x60);
    let x240 = gf256_mul(x120, x120);
    let inv = gf256_mul(gf256_mul(x240, x12), x2);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 0..10 {
        let prev = rk[r];
        let mut next = [0u8; 16];
        next[0] = prev[0] ^ aes_sbox_ct(prev[13]) ^ RCON[r];
        next[1] = prev[1] ^ aes_sbox_ct(prev[14]);
        next[2] = prev[2] ^ aes_sbox_ct(prev[15]);
        next[3] = prev[3] ^ aes_sbox_ct(prev[12]);
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[r + 1] = next;
    }
    rk
}

#[inline]
fn xtime(a: u8) -> u8 {
    let hi = 0u8.wrapping_sub(a >> 7);
    (a << 1) ^ (0x1B & hi)
}

fn aes128_encrypt_block(rk: &[[u8; 16]; 11], mut s: [u8; 16]) -> [u8; 16] {
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = aes_sbox_ct(*b);
        }
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;
        s.swap(2, 10);
        s.swap(6, 14);
        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;
        if round < 10 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ t ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

struct SoftAes128Hp {
    rk: [[u8; 16]; 11],
}

impl Drop for SoftAes128Hp {
    fn drop(&mut self) {
        for k in &mut self.rk {
            k.zeroize();
        }
    }
}

impl SoftAes128Hp {
    fn new(key: &[u8; 16]) -> Self {
        Self {
            rk: aes128_expand_key(key),
        }
    }
}

impl QuicHeaderProtectionKey for SoftAes128Hp {
    fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let enc = aes128_encrypt_block(&self.rk, *sample);
        [enc[0], enc[1], enc[2], enc[3], enc[4]]
    }
}

struct SoftAes128Gcm {
    rk: [[u8; 16]; 11],
    h: u128,
}

impl Drop for SoftAes128Gcm {
    fn drop(&mut self) {
        for k in &mut self.rk {
            k.zeroize();
        }
        self.h.zeroize();
    }
}

impl SoftAes128Gcm {
    fn new(key: &[u8; 16]) -> Self {
        let rk = aes128_expand_key(key);
        let h = u128::from_be_bytes(aes128_encrypt_block(&rk, [0u8; 16]));
        Self { rk, h }
    }

    #[inline]
    fn gf128_mul(x: u128, mut v: u128) -> u128 {
        const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
        let mut z = 0u128;
        for i in 0..128 {
            let bit = (x >> (127 - i)) & 1;
            z ^= v & 0u128.wrapping_sub(bit);
            let lsb = v & 1;
            v = (v >> 1) ^ (R & 0u128.wrapping_sub(lsb));
        }
        z
    }

    fn ctr_xor(&self, nonce: &[u8; 12], buf: &mut [u8]) {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(nonce);
        let mut ctr = 2u32;
        for chunk in buf.chunks_mut(16) {
            j[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            let ks = aes128_encrypt_block(&self.rk, j);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    }

    fn ghash_update(&self, y: &mut u128, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for c in chunks {
            *y = Self::gf128_mul(*y ^ u128::from_be_bytes(*c), self.h);
        }
        if !rem.is_empty() {
            let mut pad = [0u8; 16];
            pad[..rem.len()].copy_from_slice(rem);
            *y = Self::gf128_mul(*y ^ u128::from_be_bytes(pad), self.h);
        }
    }

    fn compute_tag(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut y = 0u128;
        self.ghash_update(&mut y, aad);
        self.ghash_update(&mut y, ct);
        let lens = (((aad.len() as u128) * 8) << 64) | ((ct.len() as u128) * 8);
        y = Self::gf128_mul(y ^ lens, self.h);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let mask = u128::from_be_bytes(aes128_encrypt_block(&self.rk, j0));
        (y ^ mask).to_be_bytes()
    }
}

impl QuicAeadKey for SoftAes128Gcm {
    fn encrypt_in_place_detached(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        self.ctr_xor(nonce, buf);
        self.compute_tag(nonce, aad, buf)
    }

    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let expected = self.compute_tag(nonce, aad, buf);
        if !ct_eq(&expected, tag) {
            return false;
        }
        self.ctr_xor(nonce, buf);
        true
    }
}

// --- Pure-Rust constant-time ChaCha20-Poly1305 & ChaCha20 HP ---

fn chacha20_block(key: &[u32; 8], ctr: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let init = [
        0x6170_7865,
        0x3320_646E,
        0x7962_2D32,
        0x6B20_6574,
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        ctr,
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    let mut x = init;
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
        };
    }
    for _ in 0..10 {
        qr!(0, 4, 8, 12);
        qr!(1, 5, 9, 13);
        qr!(2, 6, 10, 14);
        qr!(3, 7, 11, 15);
        qr!(0, 5, 10, 15);
        qr!(1, 6, 11, 12);
        qr!(2, 7, 8, 13);
        qr!(3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

struct SoftChaCha20Hp {
    key: [u32; 8],
}

impl Drop for SoftChaCha20Hp {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SoftChaCha20Hp {
    fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 8];
        for i in 0..8 {
            w[i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        Self { key: w }
    }
}

impl QuicHeaderProtectionKey for SoftChaCha20Hp {
    fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        // RFC 9001 §5.4.4: counter = sample[0..4] LE, nonce = sample[4..16].
        let ctr = u32::from_le_bytes(sample[0..4].try_into().unwrap());
        let nonce = [
            u32::from_le_bytes(sample[4..8].try_into().unwrap()),
            u32::from_le_bytes(sample[8..12].try_into().unwrap()),
            u32::from_le_bytes(sample[12..16].try_into().unwrap()),
        ];
        let blk = chacha20_block(&self.key, ctr, &nonce);
        [blk[0], blk[1], blk[2], blk[3], blk[4]]
    }
}

struct Poly1305 {
    r0: u64,
    r1: u64,
    r2: u64,
    s1: u64,
    s2: u64,
    h0: u64,
    h1: u64,
    h2: u64,
    pad0: u64,
    pad1: u64,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        let r0 = t0 & 0x0FFC_0FFF_FFFF;
        let r1 = ((t0 >> 44) | (t1 << 20)) & 0x0FFF_FFC0_FFFF;
        let r2 = (t1 >> 24) & 0x000F_FFFF_FC0F;
        Self {
            r0,
            r1,
            r2,
            s1: r1 * 20,
            s2: r2 * 20,
            h0: 0,
            h1: 0,
            h2: 0,
            pad0: u64::from_le_bytes(key[16..24].try_into().unwrap()),
            pad1: u64::from_le_bytes(key[24..32].try_into().unwrap()),
        }
    }

    fn block(&mut self, msg: &[u8; 16]) {
        let t0 = u64::from_le_bytes(msg[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        let h0 = self.h0 + (t0 & 0x0FFF_FFFF_FFFF);
        let h1 = self.h1 + (((t0 >> 44) | (t1 << 20)) & 0x0FFF_FFFF_FFFF);
        let h2 = self.h2 + ((t1 >> 24) | (1 << 40));

        let d0 = u128::from(h0) * u128::from(self.r0)
            + u128::from(h1) * u128::from(self.s2)
            + u128::from(h2) * u128::from(self.s1);
        let mut d1 = u128::from(h0) * u128::from(self.r1)
            + u128::from(h1) * u128::from(self.r0)
            + u128::from(h2) * u128::from(self.s2);
        let mut d2 = u128::from(h0) * u128::from(self.r2)
            + u128::from(h1) * u128::from(self.r1)
            + u128::from(h2) * u128::from(self.r0);

        let mut c = (d0 >> 44) as u64;
        self.h0 = (d0 as u64) & 0x0FFF_FFFF_FFFF;
        d1 += u128::from(c);
        c = (d1 >> 44) as u64;
        self.h1 = (d1 as u64) & 0x0FFF_FFFF_FFFF;
        d2 += u128::from(c);
        c = (d2 >> 42) as u64;
        self.h2 = (d2 as u64) & 0x03FF_FFFF_FFFF;
        self.h0 += c * 5;
        c = self.h0 >> 44;
        self.h0 &= 0x0FFF_FFFF_FFFF;
        self.h1 += c;
    }

    fn update_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for c in chunks {
            self.block(c);
        }
        if !rem.is_empty() {
            let mut pad = [0u8; 16];
            pad[..rem.len()].copy_from_slice(rem);
            self.block(&pad);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut c = self.h1 >> 44;
        self.h1 &= 0x0FFF_FFFF_FFFF;
        self.h2 += c;
        c = self.h2 >> 42;
        self.h2 &= 0x03FF_FFFF_FFFF;
        self.h0 += c * 5;
        c = self.h0 >> 44;
        self.h0 &= 0x0FFF_FFFF_FFFF;
        self.h1 += c;
        c = self.h1 >> 44;
        self.h1 &= 0x0FFF_FFFF_FFFF;
        self.h2 += c;
        c = self.h2 >> 42;
        self.h2 &= 0x03FF_FFFF_FFFF;
        self.h0 += c * 5;
        c = self.h0 >> 44;
        self.h0 &= 0x0FFF_FFFF_FFFF;
        self.h1 += c;

        let mut g0 = self.h0 + 5;
        c = g0 >> 44;
        g0 &= 0x0FFF_FFFF_FFFF;
        let mut g1 = self.h1 + c;
        c = g1 >> 44;
        g1 &= 0x0FFF_FFFF_FFFF;
        let g2 = (self.h2 + c).wrapping_sub(1 << 42);

        let mask = (g2 >> 63).wrapping_sub(1);
        let inv = !mask;
        self.h0 = (self.h0 & inv) | (g0 & mask);
        self.h1 = (self.h1 & inv) | (g1 & mask);
        self.h2 = (self.h2 & inv) | (g2 & mask);

        let f0 = u128::from(self.h0 | (self.h1 << 44)) + u128::from(self.pad0);
        let f1 = u128::from((self.h1 >> 20) | (self.h2 << 24)) + u128::from(self.pad1) + (f0 >> 64);
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(f0 as u64).to_le_bytes());
        out[8..16].copy_from_slice(&(f1 as u64).to_le_bytes());
        out
    }
}

struct SoftChaCha20Poly1305 {
    key: [u32; 8],
}

impl Drop for SoftChaCha20Poly1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SoftChaCha20Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 8];
        for i in 0..8 {
            w[i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        Self { key: w }
    }

    fn parse_nonce(nonce: &[u8; 12]) -> [u32; 3] {
        [
            u32::from_le_bytes(nonce[0..4].try_into().unwrap()),
            u32::from_le_bytes(nonce[4..8].try_into().unwrap()),
            u32::from_le_bytes(nonce[8..12].try_into().unwrap()),
        ]
    }

    fn xor_stream(&self, nonce: &[u32; 3], buf: &mut [u8]) {
        let mut ctr = 1u32;
        for chunk in buf.chunks_mut(64) {
            let ks = chacha20_block(&self.key, ctr, nonce);
            ctr = ctr.wrapping_add(1);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    }

    fn compute_tag(&self, nonce: &[u32; 3], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut otk_blk = chacha20_block(&self.key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_blk[..32]);
        otk_blk.zeroize();
        let mut mac = Poly1305::new(&otk);
        otk.zeroize();
        mac.update_padded(aad);
        mac.update_padded(ct);
        let mut lens = [0u8; 16];
        lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        mac.block(&lens);
        mac.finalize()
    }
}

impl QuicAeadKey for SoftChaCha20Poly1305 {
    fn encrypt_in_place_detached(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        let nw = Self::parse_nonce(nonce);
        self.xor_stream(&nw, buf);
        self.compute_tag(&nw, aad, buf)
    }

    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let nw = Self::parse_nonce(nonce);
        let expected = self.compute_tag(&nw, aad, buf);
        if !ct_eq(&expected, tag) {
            return false;
        }
        self.xor_stream(&nw, buf);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9001_appendix_a1_initial_secrets_and_packet_protection() {
        // RFC 9001 Appendix A.1 official test vector!
        let provider = SoftQuicCryptoProvider::new(b"test-seed");
        let dcid = Cid::from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        let initial_secret = hkdf_extract(&provider, &QUIC_V1_INITIAL_SALT, dcid.as_slice());
        assert_eq!(
            initial_secret,
            [
                0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43, 0x24, 0x96, 0xad, 0xed, 0xb0, 0x08,
                0x51, 0x92, 0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9, 0xfb, 0x81, 0x15, 0xc1,
                0xe9, 0xed, 0x0a, 0x44
            ]
        );

        let mut client_in = [0u8; 32];
        hkdf_expand_label(
            &provider,
            &initial_secret,
            b"client in",
            b"",
            &mut client_in,
        );
        assert_eq!(
            client_in,
            [
                0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03,
                0x23, 0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f,
                0x6c, 0x35, 0x7a, 0xea
            ]
        );

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&provider, &client_in, b"quic key", b"", &mut key);
        hkdf_expand_label(&provider, &client_in, b"quic iv", b"", &mut iv);
        hkdf_expand_label(&provider, &client_in, b"quic hp", b"", &mut hp);
        assert_eq!(
            key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );

        // Full packet protect -> unprotect roundtrip (client -> server).
        let client_keys = derive_initial_keys(&provider, dcid, false);
        let server_keys = derive_initial_keys(&provider, dcid, true);
        let mut pkt = [0u8; 1280];
        let scid = Cid::from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
        let n = build_long_packet(
            &client_keys.tx,
            LongPacketType::Initial,
            dcid,
            scid,
            &[],
            2,
            4,
            b"initial-crypto-payload",
            1200,
            &mut pkt,
        )
        .unwrap();
        assert_eq!(n, 1200);
        let (total_len, pn_offset) = match crate::wire::parse_raw_header(&pkt[..n], 8).unwrap() {
            crate::wire::RawPacketHeader::Long(lh) => (lh.total_len, lh.pn_offset),
            _ => panic!("expected long header"),
        };
        let (pn, kp, pay_off, pay_len) = server_keys
            .rx
            .unprotect_in_place(&mut pkt[..total_len], pn_offset, None, true)
            .unwrap();
        assert_eq!(pn, 2);
        assert!(!kp);
        assert!(pkt[pay_off..pay_off + pay_len].starts_with(b"initial-crypto-payload"));
    }

    #[test]
    fn rfc9001_appendix_a4_retry_integrity_tag() {
        let provider = SoftQuicCryptoProvider::new(b"retry");
        let odcid = Cid::from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        // RFC 9001 Appendix A.4 Retry packet without trailing 16-byte tag.
        let retry_wo_tag: &[u8] = &[
            0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
        ];
        let tag = compute_retry_integrity_tag(&provider, odcid, retry_wo_tag);
        assert_eq!(
            tag,
            [
                0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24,
                0x96, 0xba
            ]
        );
    }
}
