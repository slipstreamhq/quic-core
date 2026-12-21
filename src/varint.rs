//! RFC 9000 §16 QUIC variable-length integer encoding (`0..=2^62 - 1`).

use crate::error::QuicError;

/// Maximum value representable by a QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Returns the minimum encoded byte length (`1`, `2`, `4`, or `8`) for `v`.
#[inline]
pub const fn varint_len(v: u64) -> Option<usize> {
    if v < (1 << 6) {
        Some(1)
    } else if v < (1 << 14) {
        Some(2)
    } else if v < (1 << 30) {
        Some(4)
    } else if v <= MAX_VARINT {
        Some(8)
    } else {
        None
    }
}

/// Encodes `v` into `dst` using the shortest RFC 9000 varint representation,
/// returning the number of bytes written.
#[inline]
pub fn encode_varint(v: u64, dst: &mut [u8]) -> Result<usize, QuicError> {
    if v < (1 << 6) {
        if dst.is_empty() {
            return Err(QuicError::BufferTooShort);
        }
        dst[0] = v as u8;
        Ok(1)
    } else if v < (1 << 14) {
        if dst.len() < 2 {
            return Err(QuicError::BufferTooShort);
        }
        let b = ((v as u16) | 0x4000).to_be_bytes();
        dst[..2].copy_from_slice(&b);
        Ok(2)
    } else if v < (1 << 30) {
        if dst.len() < 4 {
            return Err(QuicError::BufferTooShort);
        }
        let b = ((v as u32) | 0x8000_0000).to_be_bytes();
        dst[..4].copy_from_slice(&b);
        Ok(4)
    } else if v <= MAX_VARINT {
        if dst.len() < 8 {
            return Err(QuicError::BufferTooShort);
        }
        let b = (v | 0xC000_0000_0000_0000).to_be_bytes();
        dst[..8].copy_from_slice(&b);
        Ok(8)
    } else {
        Err(QuicError::VarIntOverflow)
    }
}

/// Encodes `v` into `dst` using a fixed 2-byte varint (`0..=16383`, useful for
/// backpatching Long Header `Length` fields in place).
#[inline]
pub fn encode_varint_2(v: u64, dst: &mut [u8]) -> Result<usize, QuicError> {
    if v >= (1 << 14) {
        return Err(QuicError::VarIntOverflow);
    }
    if dst.len() < 2 {
        return Err(QuicError::BufferTooShort);
    }
    let b = ((v as u16) | 0x4000).to_be_bytes();
    dst[..2].copy_from_slice(&b);
    Ok(2)
}

/// Appends the shortest RFC 9000 varint encoding of `v` onto `out`.
#[inline]
pub fn push_varint(out: &mut alloc::vec::Vec<u8>, v: u64) -> Result<usize, QuicError> {
    let mut tmp = [0u8; 8];
    let n = encode_varint(v, &mut tmp)?;
    out.extend_from_slice(&tmp[..n]);
    Ok(n)
}

/// Decodes a QUIC variable-length integer from `src`, returning `(value, bytes_read)`.
#[inline]
pub fn decode_varint(src: &[u8]) -> Result<(u64, usize), QuicError> {
    let first = *src.first().ok_or(QuicError::UnexpectedEof)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if src.len() < len {
        return Err(QuicError::UnexpectedEof);
    }
    let val = match len {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, src[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3F, src[1], src[2], src[3]])),
        8 => u64::from_be_bytes([
            first & 0x3F,
            src[1],
            src[2],
            src[3],
            src[4],
            src[5],
            src[6],
            src[7],
        ]),
        _ => unreachable!(),
    };
    Ok((val, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_section16_sample_vectors() {
        // RFC 9000 §A.1 Table 1 test vectors.
        let vectors: &[(&[u8], u64)] = &[
            (&[0x25], 37),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            // Non-canonical 2-byte encoding of 37 (allowed by RFC 9000 §16).
            (&[0x40, 0x25], 37),
        ];
        for &(bytes, expected) in vectors {
            let (v, n) = decode_varint(bytes).unwrap();
            assert_eq!(v, expected);
            assert_eq!(n, bytes.len());
        }

        let mut buf = [0u8; 8];
        for &val in &[
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            MAX_VARINT,
        ] {
            let n = encode_varint(val, &mut buf).unwrap();
            assert_eq!(Some(n), varint_len(val));
            let (dec, m) = decode_varint(&buf[..n]).unwrap();
            assert_eq!(dec, val);
            assert_eq!(m, n);
        }
        assert_eq!(
            encode_varint(MAX_VARINT + 1, &mut buf),
            Err(QuicError::VarIntOverflow)
        );
    }
}
