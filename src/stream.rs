//! RFC 9000 §2-4 multiplexed QUIC streams, ordered byte reassembly,
//! retransmission-capable send buffers, and connection + stream flow control.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use crate::error::{QuicError, TransportErrorCode};

/// Maximum buffered out-of-order `CRYPTO` bytes per encryption level (`64 KiB`).
pub const MAX_CRYPTO_BUFFER_BYTES: usize = 65_536;

/// Returns `true` if `stream_id` is client-initiated (RFC 9000 §2.1 bit 0 == 0).
#[inline]
pub const fn is_client_stream(stream_id: u64) -> bool {
    (stream_id & 0x01) == 0
}

/// Returns `true` if `stream_id` is bidirectional (RFC 9000 §2.1 bit 1 == 0).
#[inline]
pub const fn is_bidi_stream(stream_id: u64) -> bool {
    (stream_id & 0x02) == 0
}

/// Returns `true` if `stream_id` was initiated locally.
#[inline]
pub const fn is_local_stream(stream_id: u64, is_server: bool) -> bool {
    is_client_stream(stream_id) != is_server
}

/// Ordered byte-stream reassembly buffer used for both `CRYPTO` and `STREAM`
/// receive paths. Handles arbitrary out-of-order, duplicate, and overlapping
/// chunks while enforcing strict upper bounds on buffered bytes.
#[derive(Debug, Clone)]
pub struct RecvStreamBuf {
    chunks: BTreeMap<u64, Vec<u8>>,
    /// Next contiguous byte offset to be read by the consumer.
    read_offset: u64,
    /// Highest received byte offset + 1 (for flow control & final-size validation).
    max_recv_offset: u64,
    /// Known final stream size once `FIN` or `RESET_STREAM` is observed.
    final_size: Option<u64>,
    /// Maximum allowed buffered bytes ahead of `read_offset`.
    max_buffer_bytes: usize,
    /// Current sum of buffered out-of-order/unread chunk bytes.
    buffered_bytes: usize,
}

impl RecvStreamBuf {
    /// Creates an empty receive reassembly buffer capped at `max_buffer_bytes`.
    pub const fn new(max_buffer_bytes: usize) -> Self {
        Self {
            chunks: BTreeMap::new(),
            read_offset: 0,
            max_recv_offset: 0,
            final_size: None,
            max_buffer_bytes,
            buffered_bytes: 0,
        }
    }

    /// Next contiguous offset awaiting consumption.
    #[inline]
    pub const fn read_offset(&self) -> u64 {
        self.read_offset
    }

    /// Highest byte end offset ever received on this stream.
    #[inline]
    pub const fn max_recv_offset(&self) -> u64 {
        self.max_recv_offset
    }

    /// Known final size if `FIN` or `RESET_STREAM` has been observed.
    #[inline]
    pub const fn final_size(&self) -> Option<u64> {
        self.final_size
    }

    /// Returns `true` if the stream has received `FIN` and all bytes up to
    /// `final_size` have been consumed.
    #[inline]
    pub const fn is_finished(&self) -> bool {
        match self.final_size {
            Some(fin) => self.read_offset >= fin,
            None => false,
        }
    }

    /// Returns `true` if contiguous unread bytes are ready at `read_offset` or
    /// `FIN` has just been reached.
    pub fn has_readable(&self) -> bool {
        if let Some((&off, _)) = self.chunks.first_key_value()
            && off <= self.read_offset
        {
            return true;
        }
        false
    }

    /// Inserts a received `(offset, data, fin)` frame, validating RFC 9000
    /// final-size invariants and returning the delta by which `max_recv_offset`
    /// increased (for connection-level flow control accounting).
    pub fn push(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        is_crypto: bool,
    ) -> Result<u64, QuicError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(QuicError::Transport(
                TransportErrorCode::FrameEncodingError,
                "stream offset overflow",
            ))?;

        if let Some(known_fin) = self.final_size {
            if end > known_fin || (fin && end != known_fin) {
                return Err(QuicError::Transport(
                    TransportErrorCode::FinalSizeError,
                    "conflicting stream final size",
                ));
            }
        } else if fin {
            if end < self.max_recv_offset {
                return Err(QuicError::Transport(
                    TransportErrorCode::FinalSizeError,
                    "FIN offset smaller than previously received data",
                ));
            }
            self.final_size = Some(end);
        }

        let new_bytes_delta = end.saturating_sub(self.max_recv_offset);
        if end > self.max_recv_offset {
            self.max_recv_offset = end;
        }

        // Drop bytes already consumed by the application.
        if end <= self.read_offset || data.is_empty() {
            return Ok(new_bytes_delta);
        }
        let trim_front = self.read_offset.saturating_sub(offset) as usize;
        let eff_off = offset + trim_front as u64;
        let eff_data = &data[trim_front..];

        // Cap buffered window ahead of `read_offset`.
        if end.saturating_sub(self.read_offset) > self.max_buffer_bytes as u64 {
            let code = if is_crypto {
                TransportErrorCode::CryptoBufferExceeded
            } else {
                TransportErrorCode::FlowControlError
            };
            return Err(QuicError::Transport(code, "receive buffer limit exceeded"));
        }

        // Insert only non-overlapping segments cleanly.
        let mut cursor = eff_off;
        let mut slice = eff_data;
        while !slice.is_empty() {
            // Check any existing chunk starting at or before `cursor`.
            let overlap_prev = self
                .chunks
                .range(..=cursor)
                .next_back()
                .map(|(&k, v)| (k, k + v.len() as u64));
            if let Some((_, prev_end)) = overlap_prev
                && prev_end > cursor
            {
                let skip = (prev_end - cursor).min(slice.len() as u64) as usize;
                cursor += skip as u64;
                slice = &slice[skip..];
                continue;
            }
            // Trim against any following chunk starting after `cursor`.
            let next_start = self.chunks.range(cursor..).next().map(|(&k, _)| k);
            let take = match next_start {
                Some(ns) => (ns - cursor).min(slice.len() as u64) as usize,
                None => slice.len(),
            };
            if take > 0 {
                if self.buffered_bytes.saturating_add(take) > self.max_buffer_bytes {
                    let code = if is_crypto {
                        TransportErrorCode::CryptoBufferExceeded
                    } else {
                        TransportErrorCode::FlowControlError
                    };
                    return Err(QuicError::Transport(code, "buffered byte cap exceeded"));
                }
                self.chunks.insert(cursor, slice[..take].to_vec());
                self.buffered_bytes += take;
                cursor += take as u64;
                slice = &slice[take..];
            }
        }

        Ok(new_bytes_delta)
    }

    /// Copies contiguous ordered bytes into `dst`, returning `(bytes_read, fin)`.
    pub fn read(&mut self, dst: &mut [u8]) -> (usize, bool) {
        let mut written = 0usize;
        while written < dst.len() {
            let Some((&off, _)) = self.chunks.first_key_value() else {
                break;
            };
            if off > self.read_offset {
                break;
            }
            let mut chunk = self.chunks.pop_first().unwrap().1;
            let skip = self.read_offset.saturating_sub(off) as usize;
            if skip >= chunk.len() {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
                continue;
            }
            let avail = chunk.len() - skip;
            let take = avail.min(dst.len() - written);
            dst[written..written + take].copy_from_slice(&chunk[skip..skip + take]);
            written += take;
            self.read_offset += take as u64;
            if take < avail {
                let rem = chunk.split_off(skip + take);
                self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
                self.chunks.insert(self.read_offset, rem);
            } else {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
            }
        }
        (written, self.is_finished())
    }

    /// Drains all currently contiguous bytes into a `Vec<u8>`.
    pub fn drain_contiguous(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some((&off, _)) = self.chunks.first_key_value() {
            if off > self.read_offset {
                break;
            }
            let chunk = self.chunks.pop_first().unwrap().1;
            self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
            let skip = self.read_offset.saturating_sub(off) as usize;
            if skip < chunk.len() {
                out.extend_from_slice(&chunk[skip..]);
                self.read_offset += (chunk.len() - skip) as u64;
            }
        }
        out
    }
}

/// Retransmission-capable ordered send buffer used for both `CRYPTO` and `STREAM`.
#[derive(Debug, Clone)]
pub struct SendStreamBuf {
    /// Byte offset corresponding to `buf[0]`.
    base_offset: u64,
    /// Unacknowledged bytes starting at `base_offset`.
    buf: VecDeque<u8>,
    /// Next unsent byte offset (strictly monotonic for first-time transmission).
    next_send_offset: u64,
    /// Lost `(offset, len)` ranges queued for priority retransmission.
    retransmit: VecDeque<(u64, usize)>,
    /// Acknowledged intervals `start -> end` (`start < end`) ahead of `base_offset`.
    acked: BTreeMap<u64, u64>,
    /// Application queued `FIN`.
    fin_queued: bool,
    /// `FIN` has been transmitted at least once.
    fin_sent: bool,
    /// Lost `FIN` needs retransmission.
    fin_retransmit: bool,
    /// `FIN` was acknowledged by the peer.
    fin_acked: bool,
}

impl Default for SendStreamBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl SendStreamBuf {
    /// Creates an empty send buffer.
    pub const fn new() -> Self {
        Self {
            base_offset: 0,
            buf: VecDeque::new(),
            next_send_offset: 0,
            retransmit: VecDeque::new(),
            acked: BTreeMap::new(),
            fin_queued: false,
            fin_sent: false,
            fin_retransmit: false,
            fin_acked: false,
        }
    }

    /// Total bytes written by the local application (final size once `fin_queued`).
    #[inline]
    pub fn write_offset(&self) -> u64 {
        self.base_offset + self.buf.len() as u64
    }

    /// Highest byte offset transmitted at least once.
    #[inline]
    pub const fn sent_offset(&self) -> u64 {
        self.next_send_offset
    }

    /// Appends plaintext bytes (and optional `fin`) to the send queue.
    pub fn write(&mut self, data: &[u8], fin: bool) -> Result<usize, QuicError> {
        if self.fin_queued {
            return Err(QuicError::InvalidState("cannot write after FIN"));
        }
        self.buf.extend(data);
        if fin {
            self.fin_queued = true;
        }
        Ok(data.len())
    }

    /// Returns `true` if there is pending new data, retransmission data, or `FIN`
    /// permitted under `max_send_offset`.
    pub fn has_pending(&self, max_send_offset: u64) -> bool {
        if !self.retransmit.is_empty() || self.fin_retransmit {
            return true;
        }
        let write_end = self.write_offset();
        if self.next_send_offset < write_end && self.next_send_offset < max_send_offset {
            return true;
        }
        self.fin_queued && !self.fin_sent && self.next_send_offset == write_end
    }

    /// Pops the next chunk `(offset, bytes, fin, is_new_bytes)` up to `max_len`
    /// bytes, respecting `max_send_offset` for new data (retransmissions ignore
    /// flow-control caps since those offsets were already permitted).
    pub fn pop_chunk(
        &mut self,
        max_len: usize,
        max_send_offset: u64,
    ) -> Option<(u64, Vec<u8>, bool, usize)> {
        let write_end = self.write_offset();

        // 1. Priority: lost ranges awaiting retransmission.
        while let Some((off, len)) = self.retransmit.pop_front() {
            let end = off + len as u64;
            if end <= self.base_offset {
                continue; // Already acknowledged and freed!
            }
            let eff_off = off.max(self.base_offset);
            let eff_len = (end - eff_off) as usize;
            let take = eff_len.min(max_len);
            if take == 0 {
                self.retransmit.push_front((eff_off, eff_len));
                return None;
            }
            if take < eff_len {
                self.retransmit
                    .push_front((eff_off + take as u64, eff_len - take));
            }
            let data = self.copy_range(eff_off, take);
            let fin = self.fin_retransmit && eff_off + take as u64 == write_end;
            if fin {
                self.fin_retransmit = false;
            }
            return Some((eff_off, data, fin, 0));
        }

        // 2. Retransmit bare FIN if lost.
        if self.fin_retransmit {
            self.fin_retransmit = false;
            return Some((write_end, Vec::new(), true, 0));
        }

        // 3. New unsent bytes within flow-control window.
        let allowed_end = write_end.min(max_send_offset);
        if self.next_send_offset < allowed_end && max_len > 0 {
            let avail = (allowed_end - self.next_send_offset) as usize;
            let take = avail.min(max_len);
            let off = self.next_send_offset;
            let data = self.copy_range(off, take);
            self.next_send_offset += take as u64;
            let fin = self.fin_queued && !self.fin_sent && self.next_send_offset == write_end;
            if fin {
                self.fin_sent = true;
            }
            return Some((off, data, fin, take));
        }

        // 4. Bare FIN once all data bytes have been transmitted.
        if self.fin_queued && !self.fin_sent && self.next_send_offset == write_end {
            self.fin_sent = true;
            return Some((write_end, Vec::new(), true, 0));
        }
        None
    }

    /// Marks `(offset, len, fin)` as lost so it will be retransmitted next.
    pub fn mark_lost(&mut self, offset: u64, len: usize, fin: bool) {
        if len > 0 && offset + len as u64 > self.base_offset {
            self.retransmit.push_back((offset, len));
        }
        if fin && !self.fin_acked {
            self.fin_retransmit = true;
        }
    }

    /// Marks `(offset, len, fin)` as acknowledged and drains contiguous head bytes.
    pub fn mark_acked(&mut self, offset: u64, len: usize, fin: bool) {
        if fin {
            self.fin_acked = true;
            self.fin_retransmit = false;
        }
        let end = offset + len as u64;
        if len == 0 || end <= self.base_offset {
            return;
        }
        let eff_start = offset.max(self.base_offset);
        // Merge into `acked` interval map.
        let mut s = eff_start;
        let mut e = end;
        let overlapping: Vec<(u64, u64)> = self
            .acked
            .range(..=e)
            .filter(|&(_, &pe)| pe >= s)
            .map(|(&ps, &pe)| (ps, pe))
            .collect();
        for (ps, pe) in overlapping {
            self.acked.remove(&ps);
            s = s.min(ps);
            e = e.max(pe);
        }
        self.acked.insert(s, e);

        // Drain contiguous acknowledged prefix starting at `base_offset`.
        if let Some((&first_s, &first_e)) = self.acked.first_key_value()
            && first_s <= self.base_offset
        {
            self.acked.pop_first();
            let advance = (first_e - self.base_offset) as usize;
            let drop_n = advance.min(self.buf.len());
            self.buf.drain(..drop_n);
            self.base_offset += drop_n as u64;
        }
    }

    /// Returns `true` if `FIN` has been sent and acknowledged and the buffer is empty.
    #[inline]
    pub fn is_fully_acked(&self) -> bool {
        self.fin_acked && self.buf.is_empty()
    }

    fn copy_range(&self, offset: u64, len: usize) -> Vec<u8> {
        let start = (offset - self.base_offset) as usize;
        let mut out = Vec::with_capacity(len);
        let (a, b) = self.buf.as_slices();
        if start < a.len() {
            let take_a = len.min(a.len() - start);
            out.extend_from_slice(&a[start..start + take_a]);
            if take_a < len {
                out.extend_from_slice(&b[..len - take_a]);
            }
        } else {
            let sb = start - a.len();
            out.extend_from_slice(&b[sb..sb + len]);
        }
        out
    }
}

/// Complete bidirectional or unidirectional QUIC application stream state.
#[derive(Debug)]
pub struct QuicStream {
    /// Stream identifier.
    pub id: u64,
    /// Receive reassembly buffer.
    pub recv: RecvStreamBuf,
    /// Send retransmission buffer.
    pub send: SendStreamBuf,
    /// Peer-advertised maximum send byte offset.
    pub max_send_offset: u64,
    /// Locally advertised maximum receive byte offset.
    pub max_recv_offset: u64,
    /// Local receive window size used for automatic `MAX_STREAM_DATA` updates.
    pub recv_window: u64,
    /// Whether we need to transmit a `MAX_STREAM_DATA` frame.
    pub need_max_stream_data: bool,
    /// Whether `StreamFinished` event has already been emitted to the application.
    pub fin_event_emitted: bool,
    /// Peer sent `RESET_STREAM(error_code)`.
    pub peer_reset_error: Option<u64>,
    /// Peer sent `STOP_SENDING(error_code)`.
    pub peer_stop_sending: Option<u64>,
}

impl QuicStream {
    /// Creates a new stream with the given initial send/receive flow-control windows.
    pub fn new(id: u64, max_send_offset: u64, recv_window: u64) -> Self {
        Self {
            id,
            recv: RecvStreamBuf::new(recv_window.min(4 * 1024 * 1024) as usize),
            send: SendStreamBuf::new(),
            max_send_offset,
            max_recv_offset: recv_window,
            recv_window,
            need_max_stream_data: false,
            fin_event_emitted: false,
            peer_reset_error: None,
            peer_stop_sending: None,
        }
    }

    /// Reads ordered bytes and triggers a `MAX_STREAM_DATA` window refresh when
    /// at least half of the advertised receive window has been consumed.
    pub fn read(&mut self, dst: &mut [u8]) -> (usize, bool) {
        let (n, fin) = self.recv.read(dst);
        if n > 0 && self.recv.final_size().is_none() {
            let remaining = self.max_recv_offset.saturating_sub(self.recv.read_offset());
            if remaining <= self.recv_window / 2 {
                self.max_recv_offset = self.recv.read_offset().saturating_add(self.recv_window);
                self.need_max_stream_data = true;
            }
        }
        (n, fin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_buf_reassembles_out_of_order_and_overlapping_chunks() {
        let mut rx = RecvStreamBuf::new(4096);
        assert_eq!(rx.push(5, b"world", true, false).unwrap(), 10);
        assert!(!rx.has_readable());
        // Overlapping duplicate + prefix.
        assert_eq!(rx.push(0, b"hello wo", false, false).unwrap(), 0);
        assert!(rx.has_readable());
        let mut out = [0u8; 32];
        let (n, fin) = rx.read(&mut out);
        assert_eq!(&out[..n], b"helloworld");
        assert!(fin);
        // Conflicting final size must fail with FinalSizeError.
        assert_eq!(
            rx.push(10, b"!", true, false),
            Err(QuicError::Transport(
                TransportErrorCode::FinalSizeError,
                "conflicting stream final size"
            ))
        );
    }

    #[test]
    fn send_buf_handles_retransmit_and_partial_acks() {
        let mut tx = SendStreamBuf::new();
        tx.write(b"abcdefghij", true).unwrap();
        let (o1, d1, f1, n1) = tx.pop_chunk(4, 100).unwrap();
        assert_eq!(
            (o1, d1.as_slice(), f1, n1),
            (0, b"abcd".as_slice(), false, 4)
        );
        let (o2, d2, f2, n2) = tx.pop_chunk(6, 100).unwrap();
        assert_eq!(
            (o2, d2.as_slice(), f2, n2),
            (4, b"efghij".as_slice(), true, 6)
        );
        // Ack second chunk, lose first chunk -> first chunk retransmits!
        tx.mark_acked(4, 6, true);
        tx.mark_lost(0, 4, false);
        let (ro, rd, rf, rn) = tx.pop_chunk(4, 100).unwrap();
        assert_eq!(
            (ro, rd.as_slice(), rf, rn),
            (0, b"abcd".as_slice(), false, 0)
        );
        tx.mark_acked(0, 4, false);
        assert!(tx.is_fully_acked());
    }
}
