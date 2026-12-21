//! RFC 9000 §19 and RFC 9221 QUIC frame encoding and zero-copy decoding.

use alloc::vec::Vec;

use crate::{
    error::{QuicError, TransportErrorCode},
    varint::{MAX_VARINT, decode_varint, encode_varint, varint_len},
    wire::Cid,
};

/// Maximum additional ACK ranges parsed from a single `ACK` frame (hostile-input cap).
pub const MAX_ACK_RANGES: usize = 64;

/// Inclusive acknowledged packet number range `[start, end]` (`start <= end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckRange {
    /// Lowest packet number in the range (inclusive).
    pub start: u64,
    /// Highest packet number in the range (inclusive).
    pub end: u64,
}

/// Decoded `ACK` frame (`0x02` or `0x03` with ECN counts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    /// Largest acknowledged packet number in this frame.
    pub largest_acked: u64,
    /// Unscaled ACK delay field (multiply by `2^ack_delay_exponent` for microseconds).
    pub ack_delay_raw: u64,
    /// Descending inclusive acknowledged packet number ranges (non-empty).
    pub ranges: Vec<AckRange>,
    /// Optional ECN counts `(ect0, ect1, ecn_ce)` when frame type is `0x03`.
    pub ecn: Option<(u64, u64, u64)>,
}

/// Decoded RFC 9000 / RFC 9221 QUIC frame borrowing payload bytes directly from
/// the decrypted packet buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `0x00`: `PADDING` (collapsed run of `count` zero bytes).
    Padding(usize),
    /// `0x01`: `PING`.
    Ping,
    /// `0x02` / `0x03`: `ACK` (with optional ECN counts).
    Ack(AckFrame),
    /// `0x04`: `RESET_STREAM`.
    ResetStream {
        /// Stream identifier.
        stream_id: u64,
        /// Application protocol error code.
        error_code: u64,
        /// Final byte size sent on the stream.
        final_size: u64,
    },
    /// `0x05`: `STOP_SENDING`.
    StopSending {
        /// Stream identifier.
        stream_id: u64,
        /// Application protocol error code.
        error_code: u64,
    },
    /// `0x06`: `CRYPTO` handshake data.
    Crypto {
        /// Byte offset within the encryption level's CRYPTO stream.
        offset: u64,
        /// Handshake payload bytes.
        data: &'a [u8],
    },
    /// `0x07`: `NEW_TOKEN`.
    NewToken(&'a [u8]),
    /// `0x08..=0x0F`: `STREAM`.
    Stream {
        /// Stream identifier.
        stream_id: u64,
        /// Byte offset within the stream.
        offset: u64,
        /// Whether this frame marks the final byte of the stream (`FIN`).
        fin: bool,
        /// Stream payload bytes.
        data: &'a [u8],
    },
    /// `0x10`: `MAX_DATA`.
    MaxData(u64),
    /// `0x11`: `MAX_STREAM_DATA`.
    MaxStreamData {
        /// Stream identifier.
        stream_id: u64,
        /// New maximum byte offset permitted on this stream.
        max_data: u64,
    },
    /// `0x12` (`bidi=true`) / `0x13` (`bidi=false`): `MAX_STREAMS`.
    MaxStreams {
        /// `true` for bidirectional streams, `false` for unidirectional streams.
        bidi: bool,
        /// Maximum cumulative stream count.
        max_streams: u64,
    },
    /// `0x14`: `DATA_BLOCKED`.
    DataBlocked(u64),
    /// `0x15`: `STREAM_DATA_BLOCKED`.
    StreamDataBlocked {
        /// Stream identifier.
        stream_id: u64,
        /// Limit at which blocking occurred.
        limit: u64,
    },
    /// `0x16` / `0x17`: `STREAMS_BLOCKED`.
    StreamsBlocked {
        /// `true` for bidirectional, `false` for unidirectional.
        bidi: bool,
        /// Stream count limit at which blocking occurred.
        limit: u64,
    },
    /// `0x18`: `NEW_CONNECTION_ID`.
    NewConnectionId {
        /// Sequence number assigned to the new CID.
        seq: u64,
        /// Minimum sequence number the peer should retain.
        retire_prior_to: u64,
        /// Newly issued Connection ID (`1..=20` bytes).
        cid: Cid,
        /// 16-byte stateless reset token.
        reset_token: [u8; 16],
    },
    /// `0x19`: `RETIRE_CONNECTION_ID`.
    RetireConnectionId(u64),
    /// `0x1A`: `PATH_CHALLENGE`.
    PathChallenge([u8; 8]),
    /// `0x1B`: `PATH_RESPONSE`.
    PathResponse([u8; 8]),
    /// `0x1C` (transport) / `0x1D` (application): `CONNECTION_CLOSE`.
    ConnectionClose {
        /// `true` if type `0x1D` (application close), `false` if `0x1C` (transport close).
        is_app: bool,
        /// Transport or application error code.
        error_code: u64,
        /// Triggering frame type (`0` if unknown or application close).
        frame_type: u64,
        /// UTF-8 reason phrase bytes.
        reason: &'a [u8],
    },
    /// `0x1E`: `HANDSHAKE_DONE`.
    HandshakeDone,
    /// `0x30` / `0x31`: RFC 9221 unreliable `DATAGRAM`.
    Datagram(&'a [u8]),
}

impl Frame<'_> {
    /// Returns `true` if this frame is ACK-eliciting per RFC 9002 §2
    /// (every frame except `PADDING`, `ACK`, and `CONNECTION_CLOSE`).
    #[inline]
    pub const fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding(_) | Self::Ack(_) | Self::ConnectionClose { .. }
        )
    }
}

/// Decodes one QUIC frame from `src`, returning `(frame, bytes_consumed)`.
pub fn decode_frame(src: &[u8]) -> Result<(Frame<'_>, usize), QuicError> {
    if src.is_empty() {
        return Err(QuicError::UnexpectedEof);
    }
    let first = src[0];
    if first == 0x00 {
        let count = src.iter().take_while(|&&b| b == 0x00).count();
        return Ok((Frame::Padding(count), count));
    }
    let (frame_ty, mut off) = decode_varint(src).map_err(|_| {
        QuicError::Transport(
            TransportErrorCode::FrameEncodingError,
            "truncated frame type",
        )
    })?;

    match frame_ty {
        0x01 => Ok((Frame::Ping, off)),
        0x02 | 0x03 => {
            let (largest_acked, n) = read_vi(src, &mut off)?;
            let (ack_delay_raw, _) = read_vi(src, &mut off)?;
            let (range_count, _) = read_vi(src, &mut off)?;
            let (first_ack_range, _) = read_vi(src, &mut off)?;
            let _ = n;

            if first_ack_range > largest_acked {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "first_ack_range exceeds largest_acked",
                ));
            }
            if range_count > MAX_ACK_RANGES as u64 {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "ACK range count exceeds safety limit",
                ));
            }
            let mut ranges = Vec::with_capacity((range_count as usize) + 1);
            let mut smallest = largest_acked - first_ack_range;
            ranges.push(AckRange {
                start: smallest,
                end: largest_acked,
            });
            for _ in 0..range_count {
                let (gap, _) = read_vi(src, &mut off)?;
                let (ack_len, _) = read_vi(src, &mut off)?;
                let gap_plus_2 = gap.checked_add(2).ok_or(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "ACK gap overflow",
                ))?;
                let next_largest = smallest
                    .checked_sub(gap_plus_2)
                    .ok_or(QuicError::Transport(
                        TransportErrorCode::FrameEncodingError,
                        "ACK gap underflow",
                    ))?;
                let next_smallest =
                    next_largest
                        .checked_sub(ack_len)
                        .ok_or(QuicError::Transport(
                            TransportErrorCode::FrameEncodingError,
                            "ACK range underflow",
                        ))?;
                ranges.push(AckRange {
                    start: next_smallest,
                    end: next_largest,
                });
                smallest = next_smallest;
            }
            let ecn = if frame_ty == 0x03 {
                let (e0, _) = read_vi(src, &mut off)?;
                let (e1, _) = read_vi(src, &mut off)?;
                let (ce, _) = read_vi(src, &mut off)?;
                Some((e0, e1, ce))
            } else {
                None
            };
            Ok((
                Frame::Ack(AckFrame {
                    largest_acked,
                    ack_delay_raw,
                    ranges,
                    ecn,
                }),
                off,
            ))
        }
        0x04 => {
            let (stream_id, _) = read_vi(src, &mut off)?;
            let (error_code, _) = read_vi(src, &mut off)?;
            let (final_size, _) = read_vi(src, &mut off)?;
            Ok((
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                },
                off,
            ))
        }
        0x05 => {
            let (stream_id, _) = read_vi(src, &mut off)?;
            let (error_code, _) = read_vi(src, &mut off)?;
            Ok((
                Frame::StopSending {
                    stream_id,
                    error_code,
                },
                off,
            ))
        }
        0x06 => {
            let (offset, _) = read_vi(src, &mut off)?;
            let (len, _) = read_vi(src, &mut off)?;
            if offset.checked_add(len).is_none_or(|e| e > MAX_VARINT) {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "CRYPTO offset+length exceeds 2^62-1",
                ));
            }
            let data = read_slice(src, &mut off, len)?;
            Ok((Frame::Crypto { offset, data }, off))
        }
        0x07 => {
            let (len, _) = read_vi(src, &mut off)?;
            if len == 0 {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "empty NEW_TOKEN frame",
                ));
            }
            let tok = read_slice(src, &mut off, len)?;
            Ok((Frame::NewToken(tok), off))
        }
        0x08..=0x0F => {
            let has_off = (frame_ty & 0x04) != 0;
            let has_len = (frame_ty & 0x02) != 0;
            let fin = (frame_ty & 0x01) != 0;
            let (stream_id, _) = read_vi(src, &mut off)?;
            let offset = if has_off {
                read_vi(src, &mut off)?.0
            } else {
                0
            };
            let data = if has_len {
                let (len, _) = read_vi(src, &mut off)?;
                if offset.checked_add(len).is_none_or(|e| e > MAX_VARINT) {
                    return Err(QuicError::Transport(
                        TransportErrorCode::FrameEncodingError,
                        "STREAM offset+length exceeds 2^62-1",
                    ));
                }
                read_slice(src, &mut off, len)?
            } else {
                let rest = &src[off..];
                if offset
                    .checked_add(rest.len() as u64)
                    .is_none_or(|e| e > MAX_VARINT)
                {
                    return Err(QuicError::Transport(
                        TransportErrorCode::FrameEncodingError,
                        "STREAM offset+length exceeds 2^62-1",
                    ));
                }
                off = src.len();
                rest
            };
            Ok((
                Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                },
                off,
            ))
        }
        0x10 => {
            let (max_data, _) = read_vi(src, &mut off)?;
            Ok((Frame::MaxData(max_data), off))
        }
        0x11 => {
            let (stream_id, _) = read_vi(src, &mut off)?;
            let (max_data, _) = read_vi(src, &mut off)?;
            Ok((
                Frame::MaxStreamData {
                    stream_id,
                    max_data,
                },
                off,
            ))
        }
        0x12 | 0x13 => {
            let (max_streams, _) = read_vi(src, &mut off)?;
            if max_streams > (1u64 << 60) {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "MAX_STREAMS > 2^60",
                ));
            }
            Ok((
                Frame::MaxStreams {
                    bidi: frame_ty == 0x12,
                    max_streams,
                },
                off,
            ))
        }
        0x14 => {
            let (limit, _) = read_vi(src, &mut off)?;
            Ok((Frame::DataBlocked(limit), off))
        }
        0x15 => {
            let (stream_id, _) = read_vi(src, &mut off)?;
            let (limit, _) = read_vi(src, &mut off)?;
            Ok((Frame::StreamDataBlocked { stream_id, limit }, off))
        }
        0x16 | 0x17 => {
            let (limit, _) = read_vi(src, &mut off)?;
            Ok((
                Frame::StreamsBlocked {
                    bidi: frame_ty == 0x16,
                    limit,
                },
                off,
            ))
        }
        0x18 => {
            let (seq, _) = read_vi(src, &mut off)?;
            let (retire_prior_to, _) = read_vi(src, &mut off)?;
            if retire_prior_to > seq {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "NEW_CONNECTION_ID retire_prior_to > seq",
                ));
            }
            let cid_len_slice = read_slice(src, &mut off, 1)?;
            let cid_len = usize::from(cid_len_slice[0]);
            if cid_len == 0 || cid_len > 20 {
                return Err(QuicError::Transport(
                    TransportErrorCode::FrameEncodingError,
                    "invalid NEW_CONNECTION_ID length",
                ));
            }
            let cid_bytes = read_slice(src, &mut off, cid_len as u64)?;
            let cid = Cid::from_slice(cid_bytes)?;
            let tok_bytes = read_slice(src, &mut off, 16)?;
            let mut reset_token = [0u8; 16];
            reset_token.copy_from_slice(tok_bytes);
            Ok((
                Frame::NewConnectionId {
                    seq,
                    retire_prior_to,
                    cid,
                    reset_token,
                },
                off,
            ))
        }
        0x19 => {
            let (seq, _) = read_vi(src, &mut off)?;
            Ok((Frame::RetireConnectionId(seq), off))
        }
        0x1A => {
            let b = read_slice(src, &mut off, 8)?;
            let mut data = [0u8; 8];
            data.copy_from_slice(b);
            Ok((Frame::PathChallenge(data), off))
        }
        0x1B => {
            let b = read_slice(src, &mut off, 8)?;
            let mut data = [0u8; 8];
            data.copy_from_slice(b);
            Ok((Frame::PathResponse(data), off))
        }
        0x1C | 0x1D => {
            let is_app = frame_ty == 0x1D;
            let (error_code, _) = read_vi(src, &mut off)?;
            let frame_type = if is_app { 0 } else { read_vi(src, &mut off)?.0 };
            let (reason_len, _) = read_vi(src, &mut off)?;
            let reason = read_slice(src, &mut off, reason_len)?;
            Ok((
                Frame::ConnectionClose {
                    is_app,
                    error_code,
                    frame_type,
                    reason,
                },
                off,
            ))
        }
        0x1E => Ok((Frame::HandshakeDone, off)),
        0x30 => {
            let rest = &src[off..];
            off = src.len();
            Ok((Frame::Datagram(rest), off))
        }
        0x31 => {
            let (len, _) = read_vi(src, &mut off)?;
            let data = read_slice(src, &mut off, len)?;
            Ok((Frame::Datagram(data), off))
        }
        _ => Err(QuicError::Transport(
            TransportErrorCode::FrameEncodingError,
            "unknown QUIC frame type",
        )),
    }
}

/// Encodes `frame` into `dst`, returning the number of bytes written.
pub fn encode_frame(frame: &Frame<'_>, dst: &mut [u8]) -> Result<usize, QuicError> {
    let mut off = 0usize;
    match frame {
        Frame::Padding(n) => {
            if dst.len() < *n {
                return Err(QuicError::BufferTooShort);
            }
            dst[..*n].fill(0);
            off = *n;
        }
        Frame::Ping => {
            write_u8(dst, &mut off, 0x01)?;
        }
        Frame::Ack(ack) => {
            if ack.ranges.is_empty() {
                return Err(QuicError::InvalidState("ACK frame with zero ranges"));
            }
            write_u8(dst, &mut off, if ack.ecn.is_some() { 0x03 } else { 0x02 })?;
            let first = ack.ranges[0];
            write_vi(dst, &mut off, first.end)?;
            write_vi(dst, &mut off, ack.ack_delay_raw)?;
            write_vi(dst, &mut off, (ack.ranges.len() - 1) as u64)?;
            write_vi(dst, &mut off, first.end - first.start)?;
            let mut prev_smallest = first.start;
            for r in &ack.ranges[1..] {
                let gap = prev_smallest
                    .checked_sub(r.end)
                    .and_then(|d| d.checked_sub(2))
                    .ok_or(QuicError::InvalidState("unsorted/overlapping ACK ranges"))?;
                write_vi(dst, &mut off, gap)?;
                write_vi(dst, &mut off, r.end - r.start)?;
                prev_smallest = r.start;
            }
            if let Some((e0, e1, ce)) = ack.ecn {
                write_vi(dst, &mut off, e0)?;
                write_vi(dst, &mut off, e1)?;
                write_vi(dst, &mut off, ce)?;
            }
        }
        Frame::ResetStream {
            stream_id,
            error_code,
            final_size,
        } => {
            write_u8(dst, &mut off, 0x04)?;
            write_vi(dst, &mut off, *stream_id)?;
            write_vi(dst, &mut off, *error_code)?;
            write_vi(dst, &mut off, *final_size)?;
        }
        Frame::StopSending {
            stream_id,
            error_code,
        } => {
            write_u8(dst, &mut off, 0x05)?;
            write_vi(dst, &mut off, *stream_id)?;
            write_vi(dst, &mut off, *error_code)?;
        }
        Frame::Crypto { offset, data } => {
            write_u8(dst, &mut off, 0x06)?;
            write_vi(dst, &mut off, *offset)?;
            write_vi(dst, &mut off, data.len() as u64)?;
            write_slice(dst, &mut off, data)?;
        }
        Frame::NewToken(tok) => {
            write_u8(dst, &mut off, 0x07)?;
            write_vi(dst, &mut off, tok.len() as u64)?;
            write_slice(dst, &mut off, tok)?;
        }
        Frame::Stream {
            stream_id,
            offset,
            fin,
            data,
        } => {
            let mut ty = 0x08u8 | 0x02; // always include LEN so multiple frames can share a packet
            if *offset > 0 {
                ty |= 0x04;
            }
            if *fin {
                ty |= 0x01;
            }
            write_u8(dst, &mut off, ty)?;
            write_vi(dst, &mut off, *stream_id)?;
            if *offset > 0 {
                write_vi(dst, &mut off, *offset)?;
            }
            write_vi(dst, &mut off, data.len() as u64)?;
            write_slice(dst, &mut off, data)?;
        }
        Frame::MaxData(v) => {
            write_u8(dst, &mut off, 0x10)?;
            write_vi(dst, &mut off, *v)?;
        }
        Frame::MaxStreamData {
            stream_id,
            max_data,
        } => {
            write_u8(dst, &mut off, 0x11)?;
            write_vi(dst, &mut off, *stream_id)?;
            write_vi(dst, &mut off, *max_data)?;
        }
        Frame::MaxStreams { bidi, max_streams } => {
            write_u8(dst, &mut off, if *bidi { 0x12 } else { 0x13 })?;
            write_vi(dst, &mut off, *max_streams)?;
        }
        Frame::DataBlocked(v) => {
            write_u8(dst, &mut off, 0x14)?;
            write_vi(dst, &mut off, *v)?;
        }
        Frame::StreamDataBlocked { stream_id, limit } => {
            write_u8(dst, &mut off, 0x15)?;
            write_vi(dst, &mut off, *stream_id)?;
            write_vi(dst, &mut off, *limit)?;
        }
        Frame::StreamsBlocked { bidi, limit } => {
            write_u8(dst, &mut off, if *bidi { 0x16 } else { 0x17 })?;
            write_vi(dst, &mut off, *limit)?;
        }
        Frame::NewConnectionId {
            seq,
            retire_prior_to,
            cid,
            reset_token,
        } => {
            write_u8(dst, &mut off, 0x18)?;
            write_vi(dst, &mut off, *seq)?;
            write_vi(dst, &mut off, *retire_prior_to)?;
            write_u8(dst, &mut off, cid.len() as u8)?;
            write_slice(dst, &mut off, cid.as_slice())?;
            write_slice(dst, &mut off, reset_token)?;
        }
        Frame::RetireConnectionId(seq) => {
            write_u8(dst, &mut off, 0x19)?;
            write_vi(dst, &mut off, *seq)?;
        }
        Frame::PathChallenge(d) => {
            write_u8(dst, &mut off, 0x1A)?;
            write_slice(dst, &mut off, d)?;
        }
        Frame::PathResponse(d) => {
            write_u8(dst, &mut off, 0x1B)?;
            write_slice(dst, &mut off, d)?;
        }
        Frame::ConnectionClose {
            is_app,
            error_code,
            frame_type,
            reason,
        } => {
            write_u8(dst, &mut off, if *is_app { 0x1D } else { 0x1C })?;
            write_vi(dst, &mut off, *error_code)?;
            if !*is_app {
                write_vi(dst, &mut off, *frame_type)?;
            }
            write_vi(dst, &mut off, reason.len() as u64)?;
            write_slice(dst, &mut off, reason)?;
        }
        Frame::HandshakeDone => {
            write_u8(dst, &mut off, 0x1E)?;
        }
        Frame::Datagram(data) => {
            write_u8(dst, &mut off, 0x31)?;
            write_vi(dst, &mut off, data.len() as u64)?;
            write_slice(dst, &mut off, data)?;
        }
    }
    Ok(off)
}

/// Returns the header overhead in bytes for a `STREAM` frame with `stream_id`,
/// `offset`, and `data_len`.
#[inline]
pub const fn stream_frame_header_len(stream_id: u64, offset: u64, data_len: usize) -> usize {
    let mut n = 1;
    n += match varint_len(stream_id) {
        Some(v) => v,
        None => 8,
    };
    if offset > 0 {
        n += match varint_len(offset) {
            Some(v) => v,
            None => 8,
        };
    }
    n += match varint_len(data_len as u64) {
        Some(v) => v,
        None => 8,
    };
    n
}

/// Returns the header overhead in bytes for a `CRYPTO` frame with `offset` and
/// `data_len`.
#[inline]
pub const fn crypto_frame_header_len(offset: u64, data_len: usize) -> usize {
    1 + match varint_len(offset) {
        Some(v) => v,
        None => 8,
    } + match varint_len(data_len as u64) {
        Some(v) => v,
        None => 8,
    }
}

#[inline]
fn read_vi(src: &[u8], off: &mut usize) -> Result<(u64, usize), QuicError> {
    let (v, n) = decode_varint(&src[*off..]).map_err(|_| {
        QuicError::Transport(
            TransportErrorCode::FrameEncodingError,
            "truncated varint in QUIC frame",
        )
    })?;
    *off += n;
    Ok((v, n))
}

#[inline]
fn read_slice<'a>(src: &'a [u8], off: &mut usize, len: u64) -> Result<&'a [u8], QuicError> {
    let n = usize::try_from(len).map_err(|_| {
        QuicError::Transport(
            TransportErrorCode::FrameEncodingError,
            "frame slice length overflow",
        )
    })?;
    let end = off.checked_add(n).ok_or(QuicError::Transport(
        TransportErrorCode::FrameEncodingError,
        "frame slice end overflow",
    ))?;
    if src.len() < end {
        return Err(QuicError::Transport(
            TransportErrorCode::FrameEncodingError,
            "truncated frame payload",
        ));
    }
    let s = &src[*off..end];
    *off = end;
    Ok(s)
}

#[inline]
fn write_u8(dst: &mut [u8], off: &mut usize, b: u8) -> Result<(), QuicError> {
    if *off >= dst.len() {
        return Err(QuicError::BufferTooShort);
    }
    dst[*off] = b;
    *off += 1;
    Ok(())
}

#[inline]
fn write_vi(dst: &mut [u8], off: &mut usize, v: u64) -> Result<(), QuicError> {
    let n = encode_varint(v, &mut dst[*off..])?;
    *off += n;
    Ok(())
}

#[inline]
fn write_slice(dst: &mut [u8], off: &mut usize, s: &[u8]) -> Result<(), QuicError> {
    let end = off.checked_add(s.len()).ok_or(QuicError::BufferTooShort)?;
    if dst.len() < end {
        return Err(QuicError::BufferTooShort);
    }
    dst[*off..end].copy_from_slice(s);
    *off = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn roundtrip_core_frames() {
        let cid = Cid::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let frames = [
            Frame::Ping,
            Frame::Ack(AckFrame {
                largest_acked: 42,
                ack_delay_raw: 7,
                ranges: vec![
                    AckRange { start: 40, end: 42 },
                    AckRange { start: 10, end: 15 },
                ],
                ecn: Some((1, 2, 3)),
            }),
            Frame::Crypto {
                offset: 128,
                data: b"hello-crypto",
            },
            Frame::Stream {
                stream_id: 4,
                offset: 1024,
                fin: true,
                data: b"stream-data",
            },
            Frame::MaxData(1_048_576),
            Frame::MaxStreamData {
                stream_id: 4,
                max_data: 65_536,
            },
            Frame::MaxStreams {
                bidi: true,
                max_streams: 100,
            },
            Frame::NewConnectionId {
                seq: 1,
                retire_prior_to: 0,
                cid,
                reset_token: [0xAB; 16],
            },
            Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
            Frame::ConnectionClose {
                is_app: false,
                error_code: 0x0A,
                frame_type: 0x06,
                reason: b"bad frame",
            },
            Frame::HandshakeDone,
            Frame::Datagram(b"unreliable"),
        ];

        let mut buf = [0u8; 256];
        for f in &frames {
            let n = encode_frame(f, &mut buf).unwrap();
            let (dec, m) = decode_frame(&buf[..n]).unwrap();
            assert_eq!(m, n);
            assert_eq!(&dec, f);
        }
    }
}
