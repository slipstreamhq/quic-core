//! RFC 9000 §17 QUIC v1 packet headers, Connection IDs, per-core RSS CID
//! encoding, and RFC 9000 Appendix A.3 packet number reconstruction.

use core::fmt;

use crate::{
    error::{QuicError, TransportErrorCode},
    varint::{decode_varint, encode_varint, encode_varint_2},
};

/// RFC 9000 QUIC version 1 wire identifier (`0x0000_0001`).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// Maximum Connection ID length in QUIC v1 (RFC 9000 §17.2: 20 bytes).
pub const MAX_CID_LEN: usize = 20;

/// Minimum UDP payload size for a datagram carrying a QUIC Initial packet (RFC 9000 §14.1).
pub const MIN_INITIAL_DATAGRAM_LEN: usize = 1200;

/// Default server Connection ID length when using per-core RSS CID encoding.
pub const DEFAULT_SERVER_CID_LEN: usize = 8;

/// QUIC packet number space (RFC 9000 §12.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketNumberSpace {
    /// Initial packets (protected with Initial secrets).
    Initial = 0,
    /// Handshake packets (protected with Handshake secrets).
    Handshake = 1,
    /// 0-RTT and 1-RTT application packets.
    ApplicationData = 2,
}

impl PacketNumberSpace {
    /// All three packet number spaces in ascending encryption-level order.
    pub const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::ApplicationData];

    /// Numeric array index (`0`, `1`, or `2`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// QUIC Connection ID (`0..=20` bytes, stack-allocated, `Copy`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cid {
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl Cid {
    /// Empty (0-byte) Connection ID.
    pub const EMPTY: Self = Self {
        bytes: [0u8; MAX_CID_LEN],
        len: 0,
    };

    /// Constructs a [`Cid`] from a byte slice (`len <= 20`).
    #[inline]
    pub fn from_slice(src: &[u8]) -> Result<Self, QuicError> {
        if src.len() > MAX_CID_LEN {
            return Err(QuicError::Transport(
                TransportErrorCode::ProtocolViolation,
                "CID length exceeds 20 bytes",
            ));
        }
        let mut bytes = [0u8; MAX_CID_LEN];
        bytes[..src.len()].copy_from_slice(src);
        Ok(Self {
            bytes,
            len: src.len() as u8,
        })
    }

    /// Encodes a deterministic 8-byte server Connection ID embedding
    /// `(core_id, conn_slot)` plus 40 bits of random entropy so multi-queue
    /// NICs and `MetalNetPool` RSS workers can steer QUIC packets directly to
    /// the owning core in O(1) without shared locks.
    ///
    /// Wire layout: `[magic=0xA7, core_id, slot_hi, slot_lo, rand0, rand1, rand2, rand3]`.
    #[inline]
    pub const fn encode_rss(core_id: u8, slot: u16, entropy: [u8; 4]) -> Self {
        let mut bytes = [0u8; MAX_CID_LEN];
        bytes[0] = 0xA7;
        bytes[1] = core_id;
        bytes[2] = (slot >> 8) as u8;
        bytes[3] = (slot & 0xFF) as u8;
        bytes[4] = entropy[0];
        bytes[5] = entropy[1];
        bytes[6] = entropy[2];
        bytes[7] = entropy[3];
        Self { bytes, len: 8 }
    }

    /// Extracts `(core_id, conn_slot)` from an RSS-encoded server [`Cid`].
    #[inline]
    pub const fn decode_rss(&self) -> Option<(u8, u16)> {
        if self.len == 8 && self.bytes[0] == 0xA7 {
            let core_id = self.bytes[1];
            let slot = ((self.bytes[2] as u16) << 8) | (self.bytes[3] as u16);
            Some((core_id, slot))
        } else {
            None
        }
    }

    /// Returns the active CID byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the CID length in bytes (`0..=20`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if the CID is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cid(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// QUIC v1 Long Header packet type (RFC 9000 §17.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongPacketType {
    /// Initial (`0b00`).
    Initial,
    /// 0-RTT (`0b01`).
    ZeroRtt,
    /// Handshake (`0b10`).
    Handshake,
    /// Retry (`0b11`).
    Retry,
}

/// Parsed unprotected-header view of a QUIC Long Header packet prior to header
/// protection removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedLongHeader<'a> {
    /// Packet type (`Initial`, `ZeroRtt`, `Handshake`, or `Retry`).
    pub ty: LongPacketType,
    /// QUIC version (`QUIC_VERSION_1`).
    pub version: u32,
    /// Destination Connection ID.
    pub dcid: Cid,
    /// Source Connection ID.
    pub scid: Cid,
    /// Initial token bytes (empty for non-Initial packets).
    pub token: &'a [u8],
    /// Byte offset where the protected Packet Number begins.
    pub pn_offset: usize,
    /// Total byte length of this QUIC packet within the UDP datagram (allowing
    /// coalesced packets to advance directly to `datagram[total_len..]`).
    pub total_len: usize,
}

/// Parsed unprotected-header view of a QUIC 1-RTT Short Header packet prior to
/// header protection removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedShortHeader {
    /// Destination Connection ID (length determined by local server/client CID length).
    pub dcid: Cid,
    /// Byte offset where the protected Packet Number begins (`1 + dcid.len()`).
    pub pn_offset: usize,
}

/// Result of inspecting the leading byte(s) of a raw QUIC packet in a UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawPacketHeader<'a> {
    /// Long Header packet (may be coalesced with additional packets in one datagram).
    Long(ParsedLongHeader<'a>),
    /// Version Negotiation packet (`version == 0`).
    VersionNegotiation {
        /// Destination CID echoed by the server.
        dcid: Cid,
        /// Source CID echoed by the server.
        scid: Cid,
        /// Byte offset of the 4-byte-per-entry supported versions array.
        versions_offset: usize,
    },
    /// 1-RTT Short Header packet (always extends to the end of the UDP datagram).
    Short(ParsedShortHeader),
}

/// Parses the unprotected header fields of the next QUIC packet in `buf`.
///
/// `local_cid_len` is used only for 1-RTT Short Header packets (RFC 9000 §17.3)
/// because Short Headers do not carry a DCID length field on the wire.
pub fn parse_raw_header(
    buf: &[u8],
    local_cid_len: usize,
) -> Result<RawPacketHeader<'_>, QuicError> {
    let first = *buf.first().ok_or(QuicError::UnexpectedEof)?;
    let is_long = (first & 0x80) != 0;

    if !is_long {
        // RFC 9000 §17.3: Fixed bit (0x40) must be 1 for QUIC v1.
        if (first & 0x40) == 0 {
            return Err(QuicError::Transport(
                TransportErrorCode::ProtocolViolation,
                "short header fixed bit cleared",
            ));
        }
        let pn_offset = 1usize
            .checked_add(local_cid_len)
            .ok_or(QuicError::UnexpectedEof)?;
        if buf.len() < pn_offset {
            return Err(QuicError::UnexpectedEof);
        }
        let dcid = Cid::from_slice(&buf[1..pn_offset])?;
        return Ok(RawPacketHeader::Short(ParsedShortHeader {
            dcid,
            pn_offset,
        }));
    }

    // Long header minimum: 1 (first) + 4 (version) + 1 (dcid_len) + 1 (scid_len) = 7.
    if buf.len() < 7 {
        return Err(QuicError::UnexpectedEof);
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let dcid_len = usize::from(buf[5]);
    let mut off = 6usize;
    let dcid_end = off.checked_add(dcid_len).ok_or(QuicError::UnexpectedEof)?;
    if buf.len() <= dcid_end {
        return Err(QuicError::UnexpectedEof);
    }
    let dcid = Cid::from_slice(&buf[off..dcid_end])?;
    off = dcid_end;

    let scid_len = usize::from(buf[off]);
    off += 1;
    let scid_end = off.checked_add(scid_len).ok_or(QuicError::UnexpectedEof)?;
    if buf.len() < scid_end {
        return Err(QuicError::UnexpectedEof);
    }
    let scid = Cid::from_slice(&buf[off..scid_end])?;
    off = scid_end;

    if version == 0 {
        return Ok(RawPacketHeader::VersionNegotiation {
            dcid,
            scid,
            versions_offset: off,
        });
    }

    if (first & 0x40) == 0 {
        return Err(QuicError::Transport(
            TransportErrorCode::ProtocolViolation,
            "long header fixed bit cleared",
        ));
    }
    if version != QUIC_VERSION_1 {
        return Err(QuicError::UnsupportedVersion(version));
    }

    let ty = match (first >> 4) & 0x03 {
        0 => LongPacketType::Initial,
        1 => LongPacketType::ZeroRtt,
        2 => LongPacketType::Handshake,
        3 => LongPacketType::Retry,
        _ => unreachable!(),
    };

    if ty == LongPacketType::Retry {
        // Retry carries token + 16-byte integrity tag and extends to end of datagram.
        if buf.len() < off + 16 {
            return Err(QuicError::UnexpectedEof);
        }
        return Ok(RawPacketHeader::Long(ParsedLongHeader {
            ty,
            version,
            dcid,
            scid,
            token: &buf[off..buf.len() - 16],
            pn_offset: buf.len(),
            total_len: buf.len(),
        }));
    }

    let token = if ty == LongPacketType::Initial {
        let (tok_len_u64, tok_var_len) = decode_varint(&buf[off..])?;
        off += tok_var_len;
        let tok_len = usize::try_from(tok_len_u64).map_err(|_| QuicError::UnexpectedEof)?;
        let tok_end = off.checked_add(tok_len).ok_or(QuicError::UnexpectedEof)?;
        if buf.len() < tok_end {
            return Err(QuicError::UnexpectedEof);
        }
        let slice = &buf[off..tok_end];
        off = tok_end;
        slice
    } else {
        &[]
    };

    let (pkt_len_u64, len_var_len) = decode_varint(&buf[off..])?;
    off += len_var_len;
    let pkt_len = usize::try_from(pkt_len_u64).map_err(|_| QuicError::UnexpectedEof)?;
    let total_len = off.checked_add(pkt_len).ok_or(QuicError::UnexpectedEof)?;
    if buf.len() < total_len {
        return Err(QuicError::UnexpectedEof);
    }

    Ok(RawPacketHeader::Long(ParsedLongHeader {
        ty,
        version,
        dcid,
        scid,
        token,
        pn_offset: off,
        total_len,
    }))
}

/// Encodes a Long Header prefix (Initial or Handshake) with a reserved 2-byte
/// `Length` placeholder at `len_offset`, returning `(len_offset, pn_offset)`.
pub fn write_long_header_prefix(
    dst: &mut [u8],
    ty: LongPacketType,
    dcid: Cid,
    scid: Cid,
    token: &[u8],
    pn_len: usize,
) -> Result<(usize, usize), QuicError> {
    if !(1..=4).contains(&pn_len) {
        return Err(QuicError::InvalidState("invalid packet number length"));
    }
    let type_bits = match ty {
        LongPacketType::Initial => 0u8,
        LongPacketType::ZeroRtt => 1u8,
        LongPacketType::Handshake => 2u8,
        LongPacketType::Retry => 3u8,
    };
    let first = 0xC0 | (type_bits << 4) | ((pn_len - 1) as u8);
    let mut off = 0usize;
    let min_need = 7 + dcid.len() + scid.len() + 2;
    if dst.len() < min_need {
        return Err(QuicError::BufferTooShort);
    }
    dst[off] = first;
    off += 1;
    dst[off..off + 4].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
    off += 4;
    dst[off] = dcid.len() as u8;
    off += 1;
    dst[off..off + dcid.len()].copy_from_slice(dcid.as_slice());
    off += dcid.len();
    dst[off] = scid.len() as u8;
    off += 1;
    dst[off..off + scid.len()].copy_from_slice(scid.as_slice());
    off += scid.len();

    if ty == LongPacketType::Initial {
        let n = encode_varint(token.len() as u64, &mut dst[off..])?;
        off += n;
        if dst.len() < off + token.len() + 2 {
            return Err(QuicError::BufferTooShort);
        }
        dst[off..off + token.len()].copy_from_slice(token);
        off += token.len();
    }

    let len_offset = off;
    encode_varint_2(0, &mut dst[off..])?;
    off += 2;
    Ok((len_offset, off))
}

/// Encodes a 1-RTT Short Header prefix, returning `pn_offset`.
pub fn write_short_header_prefix(
    dst: &mut [u8],
    dcid: Cid,
    spin_bit: bool,
    key_phase: bool,
    pn_len: usize,
) -> Result<usize, QuicError> {
    if !(1..=4).contains(&pn_len) {
        return Err(QuicError::InvalidState("invalid packet number length"));
    }
    let need = 1 + dcid.len();
    if dst.len() < need {
        return Err(QuicError::BufferTooShort);
    }
    let mut first = 0x40 | ((pn_len - 1) as u8);
    if spin_bit {
        first |= 0x20;
    }
    if key_phase {
        first |= 0x04;
    }
    dst[0] = first;
    dst[1..1 + dcid.len()].copy_from_slice(dcid.as_slice());
    Ok(need)
}

/// Chooses the wire byte length (`1..=4`) for encoding `pn` relative to
/// `largest_acked` per RFC 9000 §17.1.
#[inline]
pub const fn encoded_pn_len(pn: u64, largest_acked: Option<u64>) -> usize {
    let num_unacked = match largest_acked {
        Some(la) => pn.saturating_sub(la).saturating_add(1),
        None => pn.saturating_add(1),
    };
    if num_unacked < (1 << 7) {
        1
    } else if num_unacked < (1 << 15) {
        2
    } else if num_unacked < (1 << 23) {
        3
    } else {
        4
    }
}

/// Writes the low `pn_len` big-endian bytes of `pn` into `dst`.
#[inline]
pub fn write_pn(pn: u64, pn_len: usize, dst: &mut [u8]) -> Result<(), QuicError> {
    if !(1..=4).contains(&pn_len) || dst.len() < pn_len {
        return Err(QuicError::BufferTooShort);
    }
    let be = (pn as u32).to_be_bytes();
    dst[..pn_len].copy_from_slice(&be[4 - pn_len..]);
    Ok(())
}

/// Reconstructs the full 62-bit packet number from a truncated wire packet
/// number per RFC 9000 Appendix A.3.
#[inline]
pub fn decode_pn(largest_pn: Option<u64>, truncated_pn: u32, pn_len: usize) -> u64 {
    let pn_nbits = (pn_len * 8) as u32;
    let expected_pn = match largest_pn {
        Some(l) => l.saturating_add(1),
        None => 0,
    };
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;

    let candidate_pn = (expected_pn & !pn_mask) | u64::from(truncated_pn);
    if candidate_pn + pn_hwin <= expected_pn && candidate_pn < (1u64 << 62) - pn_win {
        candidate_pn + pn_win
    } else if candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win {
        candidate_pn - pn_win
    } else {
        candidate_pn
    }
}

/// Reads `pn_len` (`1..=4`) big-endian bytes into a truncated `u32`.
#[inline]
pub fn read_truncated_pn(src: &[u8], pn_len: usize) -> Result<u32, QuicError> {
    if !(1..=4).contains(&pn_len) || src.len() < pn_len {
        return Err(QuicError::UnexpectedEof);
    }
    let mut val = 0u32;
    for &b in &src[..pn_len] {
        val = (val << 8) | u32::from(b);
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_appendix_a3_packet_number_decode() {
        // RFC 9000 Appendix A.3 example: largest_pn = 0xa82f30ea, truncated = 0x9b32 (16-bit) -> 0xa82f9b32.
        assert_eq!(decode_pn(Some(0xa82f_30ea), 0x9b32, 2), 0xa82f_9b32);
        // First packet with largest_pn = None.
        assert_eq!(decode_pn(None, 0, 1), 0);
        assert_eq!(decode_pn(None, 5, 1), 5);
        // Wrap-around across 8-bit boundary.
        assert_eq!(decode_pn(Some(254), 1, 1), 257);
        // Out-of-order prior packet across boundary.
        assert_eq!(decode_pn(Some(260), 250, 1), 250);
    }

    #[test]
    fn rss_cid_roundtrip() {
        let cid = Cid::encode_rss(3, 0x042B, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(cid.len(), 8);
        assert_eq!(cid.decode_rss(), Some((3, 0x042B)));
        assert_eq!(Cid::EMPTY.decode_rss(), None);
    }
}
