//! Multi-connection sans-IO QUIC v1 endpoint with O(1) Connection-ID
//! demultiplexing and per-core RSS CID allocation.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::{
    connection::{QuicConfig, QuicConnection},
    error::QuicError,
    wire::{Cid, DEFAULT_SERVER_CID_LEN, LongPacketType, RawPacketHeader, parse_raw_header},
};

/// Opaque socket-agnostic peer address (IPv4 or IPv6 + UDP port) so `quic-core`
/// compiles cleanly in `#![no_std]` without `std::net::SocketAddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerAddr {
    /// IPv4 address (stored as IPv4-mapped or raw 4 bytes; see `is_v6`).
    pub ip: [u8; 16],
    /// `false` for IPv4 (uses `ip[0..4]`), `true` for IPv6 (`ip[0..16]`).
    pub is_v6: bool,
    /// UDP port number.
    pub port: u16,
}

impl PeerAddr {
    /// Constructs an IPv4 [`PeerAddr`].
    #[inline]
    pub const fn v4(octets: [u8; 4], port: u16) -> Self {
        let mut ip = [0u8; 16];
        ip[0] = octets[0];
        ip[1] = octets[1];
        ip[2] = octets[2];
        ip[3] = octets[3];
        Self {
            ip,
            is_v6: false,
            port,
        }
    }

    /// Constructs an IPv6 [`PeerAddr`].
    #[inline]
    pub const fn v6(octets: [u8; 16], port: u16) -> Self {
        Self {
            ip: octets,
            is_v6: true,
            port,
        }
    }

    /// Returns IPv4 octets if `!self.is_v6`.
    #[inline]
    pub const fn as_v4(&self) -> Option<[u8; 4]> {
        if self.is_v6 {
            None
        } else {
            Some([self.ip[0], self.ip[1], self.ip[2], self.ip[3]])
        }
    }
}

/// Stable connection handle inside a [`QuicEndpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u64);

#[derive(Debug)]
struct EndpointEntry {
    peer: PeerAddr,
    conn: QuicConnection,
}

/// Multi-connection sans-IO QUIC v1 endpoint managing up to `max_connections`
/// concurrent connections on a single UDP socket / RSS core.
#[derive(Debug)]
pub struct QuicEndpoint {
    cfg: QuicConfig,
    core_id: u8,
    max_connections: usize,
    next_conn_id: u64,
    conns: BTreeMap<ConnId, EndpointEntry>,
    by_local_cid: BTreeMap<Cid, ConnId>,
    by_orig_dcid: BTreeMap<(PeerAddr, Cid), ConnId>,
}

impl QuicEndpoint {
    /// Creates a QUIC endpoint bound to logical RSS core `core_id` (embedded
    /// into every locally generated 8-byte server/client CID) with a hard cap
    /// of `max_connections` simultaneous connections.
    pub fn new(cfg: QuicConfig, core_id: u8, max_connections: usize) -> Self {
        Self {
            cfg,
            core_id,
            max_connections: max_connections.max(1),
            next_conn_id: 1,
            conns: BTreeMap::new(),
            by_local_cid: BTreeMap::new(),
            by_orig_dcid: BTreeMap::new(),
        }
    }

    /// Number of currently active connections.
    #[inline]
    pub fn connection_count(&self) -> usize {
        self.conns.len()
    }

    /// Returns a shared reference to connection `id`.
    #[inline]
    pub fn get(&self, id: ConnId) -> Option<&QuicConnection> {
        self.conns.get(&id).map(|e| &e.conn)
    }

    /// Returns a mutable reference to connection `id`.
    #[inline]
    pub fn get_mut(&mut self, id: ConnId) -> Option<&mut QuicConnection> {
        self.conns.get_mut(&id).map(|e| &mut e.conn)
    }

    /// Returns the peer address for connection `id`.
    #[inline]
    pub fn peer_addr(&self, id: ConnId) -> Option<PeerAddr> {
        self.conns.get(&id).map(|e| e.peer)
    }

    /// Iterates over all active connection IDs.
    pub fn conn_ids(&self) -> Vec<ConnId> {
        self.conns.keys().copied().collect()
    }

    fn alloc_rss_cid(&self, conn_id: u64) -> Cid {
        let mut entropy = [0u8; 4];
        self.cfg.crypto.fill_random(&mut entropy);
        Cid::encode_rss(self.core_id, (conn_id & 0xFFFF) as u16, entropy)
    }

    /// Initiates a new outbound client QUIC connection to `peer`.
    pub fn connect(
        &mut self,
        peer: PeerAddr,
        server_name: String,
        now_us: u64,
    ) -> Result<ConnId, QuicError> {
        if self.conns.len() >= self.max_connections {
            return Err(QuicError::LimitExceeded("max_connections reached"));
        }
        let id = ConnId(self.next_conn_id);
        self.next_conn_id += 1;
        let local_cid = self.alloc_rss_cid(id.0);
        let conn = QuicConnection::new_client(self.cfg.clone(), local_cid, server_name, now_us)?;
        self.by_local_cid.insert(local_cid, id);
        self.conns.insert(id, EndpointEntry { peer, conn });
        Ok(id)
    }

    /// Processes an incoming UDP datagram from `peer`, routing it to an existing
    /// connection or accepting a new inbound server connection on Initial.
    ///
    /// Returns `Ok(Some(conn_id))` when a connection processed the datagram.
    pub fn recv_datagram(
        &mut self,
        now_us: u64,
        peer: PeerAddr,
        datagram: &mut [u8],
    ) -> Result<Option<ConnId>, QuicError> {
        let hdr = match parse_raw_header(datagram, DEFAULT_SERVER_CID_LEN) {
            Ok(h) => h,
            Err(_) => return Ok(None),
        };

        let existing = match hdr {
            RawPacketHeader::Short(sh) => self.by_local_cid.get(&sh.dcid).copied(),
            RawPacketHeader::Long(lh) => self
                .by_local_cid
                .get(&lh.dcid)
                .copied()
                .or_else(|| self.by_orig_dcid.get(&(peer, lh.dcid)).copied()),
            RawPacketHeader::VersionNegotiation { dcid, .. } => {
                self.by_local_cid.get(&dcid).copied()
            }
        };

        if let Some(id) = existing {
            if let Some(entry) = self.conns.get_mut(&id) {
                entry.peer = peer; // Passive NAT rebinding support.
                entry.conn.recv_datagram(now_us, datagram)?;
            }
            return Ok(Some(id));
        }

        // Accept new server connection on valid QUIC v1 Initial packet.
        if let RawPacketHeader::Long(lh) = hdr
            && lh.ty == LongPacketType::Initial
            && self.cfg.server_signer.is_some()
        {
            if self.conns.len() >= self.max_connections {
                // Evict the oldest closing/draining connection so rapid
                // connection churn never starves new handshakes.
                let evict = self
                    .conns
                    .iter()
                    .find(|(_, e)| e.conn.is_closing_or_closed())
                    .map(|(&id, e)| (id, e.peer, e.conn.local_cid(), e.conn.orig_dcid()));
                if let Some((ev_id, ev_peer, ev_lcid, ev_odcid)) = evict {
                    self.conns.remove(&ev_id);
                    self.by_local_cid.remove(&ev_lcid);
                    self.by_orig_dcid.remove(&(ev_peer, ev_odcid));
                } else {
                    return Ok(None);
                }
            }
            let id = ConnId(self.next_conn_id);
            self.next_conn_id += 1;
            let local_scid = self.alloc_rss_cid(id.0);
            let orig_dcid = lh.dcid;
            let peer_scid = lh.scid;
            let mut conn = QuicConnection::new_server(
                self.cfg.clone(),
                orig_dcid,
                local_scid,
                peer_scid,
                now_us,
            )?;
            conn.recv_datagram(now_us, datagram)?;
            self.by_local_cid.insert(local_scid, id);
            self.by_orig_dcid.insert((peer, orig_dcid), id);
            self.conns.insert(id, EndpointEntry { peer, conn });
            return Ok(Some(id));
        }

        Ok(None)
    }

    /// Polls all connections for the next outbound UDP datagram, returning
    /// `Some((conn_id, peer_addr, bytes_written))`.
    pub fn poll_transmit(
        &mut self,
        now_us: u64,
        out: &mut [u8],
    ) -> Option<(ConnId, PeerAddr, usize)> {
        for (&id, entry) in &mut self.conns {
            if let Some(n) = entry.conn.poll_transmit(now_us, out) {
                return Some((id, entry.peer, n));
            }
        }
        None
    }

    /// Returns the earliest timer deadline (`us`) across all active connections.
    pub fn next_timeout_us(&self, now_us: u64) -> Option<u64> {
        self.conns
            .values()
            .filter_map(|e| e.conn.next_timeout_us(now_us))
            .min()
    }

    /// Drives expired timers on all connections and reaps closed entries.
    pub fn handle_timeout(&mut self, now_us: u64) {
        let mut closed_ids = Vec::new();
        for (&id, entry) in &mut self.conns {
            entry.conn.handle_timeout(now_us);
            if entry.conn.is_closed() {
                closed_ids.push((
                    id,
                    entry.peer,
                    entry.conn.local_cid(),
                    entry.conn.orig_dcid(),
                ));
            }
        }
        for (id, peer, lcid, odcid) in closed_ids {
            self.conns.remove(&id);
            self.by_local_cid.remove(&lcid);
            self.by_orig_dcid.remove(&(peer, odcid));
        }
    }
}
