//! Integration, packet-loss simulation, hostile-input fuzzing, HTTP/3, and
//! live cross-implementation `quinn-proto` (RFC 9000 / 9001) interop tests.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use quic_core::{
    Ed25519LeafCertVerifier, Ed25519TlsSigner, H3_ALPN, H3Connection, H3Event, PeerAddr,
    QuicCipherSuite, QuicConfig, QuicConnection, QuicCryptoProvider, QuicEndpoint, QuicEvent,
    SoftQuicCryptoProvider, TransportParameters, decode_frame, decode_qpack_header_block,
    huffman_decode, parse_raw_header,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn generate_ed25519_cert() -> (Vec<u8>, Vec<u8>) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keypair");
    let params = rcgen::CertificateParams::new(vec!["metal.local".to_string()]).expect("params");
    let cert = params.self_signed(&kp).expect("self-signed cert");
    (cert.der().to_vec(), kp.serialize_der())
}

fn drive_pair(
    client: &mut QuicEndpoint,
    server: &mut QuicEndpoint,
    cli_addr: PeerAddr,
    srv_addr: PeerAddr,
    now_us: &mut u64,
    drop_every: Option<usize>,
) {
    let mut tx_buf = vec![0u8; 1500];
    let mut pkt_idx = 0usize;
    let mut c_to_s: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut s_to_c: Vec<(u64, Vec<u8>)> = Vec::new();

    for _ in 0..80 {
        let mut progress = false;

        while let Some((_, _, n)) = client.poll_transmit(*now_us, &mut tx_buf) {
            progress = true;
            pkt_idx += 1;
            if drop_every.is_some_and(|m| pkt_idx.is_multiple_of(m)) {
                continue;
            }
            c_to_s.push((*now_us + 2_000, tx_buf[..n].to_vec()));
        }
        while let Some((_, _, n)) = server.poll_transmit(*now_us, &mut tx_buf) {
            progress = true;
            pkt_idx += 1;
            if drop_every.is_some_and(|m| pkt_idx.is_multiple_of(m)) {
                continue;
            }
            s_to_c.push((*now_us + 2_000, tx_buf[..n].to_vec()));
        }

        // Deliver packets in reverse pairs occasionally when loss simulation is on.
        if drop_every.is_some() && c_to_s.len() >= 2 {
            c_to_s.swap(0, 1);
        }

        let mut next_c_to_s = Vec::new();
        for (deliver_at, mut pkt) in c_to_s.drain(..) {
            if deliver_at <= *now_us {
                let _ = server.recv_datagram(*now_us, cli_addr, &mut pkt).unwrap();
                progress = true;
            } else {
                next_c_to_s.push((deliver_at, pkt));
            }
        }
        c_to_s = next_c_to_s;

        let mut next_s_to_c = Vec::new();
        for (deliver_at, mut pkt) in s_to_c.drain(..) {
            if deliver_at <= *now_us {
                let _ = client.recv_datagram(*now_us, srv_addr, &mut pkt).unwrap();
                progress = true;
            } else {
                next_s_to_c.push((deliver_at, pkt));
            }
        }
        s_to_c = next_s_to_c;

        client.handle_timeout(*now_us);
        server.handle_timeout(*now_us);

        if !progress {
            let next_pkt = c_to_s.iter().chain(s_to_c.iter()).map(|(t, _)| *t).min();
            let next_t = [
                next_pkt,
                client.next_timeout_us(*now_us),
                server.next_timeout_us(*now_us),
            ]
            .into_iter()
            .flatten()
            .min();
            // Do not fast-forward across the multi-second idle timeout when the
            // link is already quiescent; only advance for in-flight packets or
            // active loss/PTO/ACK timers (<= 2s).
            if let Some(t) = next_t
                && (next_pkt.is_some() || t <= *now_us + 2_000_000)
            {
                *now_us = t.max(*now_us + 500);
            } else {
                break;
            }
        } else {
            *now_us += 500;
        }
    }
}

#[test]
fn self_handshake_64k_stream_key_update_and_datagram() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto_s = Arc::new(SoftQuicCryptoProvider::new(b"srv-seed-1"));
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"cli-seed-1"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert.clone()]).unwrap());
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert),
    });

    let mut srv_cfg = QuicConfig::server(crypto_s, signer, vec![H3_ALPN.to_vec()]);
    srv_cfg.transport_params.max_datagram_frame_size = 1200;
    let mut cli_cfg = QuicConfig::client(crypto_c, verifier, vec![H3_ALPN.to_vec()]);
    cli_cfg.transport_params.max_datagram_frame_size = 1200;

    let mut server = QuicEndpoint::new(srv_cfg, 2, 16);
    let mut client = QuicEndpoint::new(cli_cfg, 0, 16);
    let cli_addr = PeerAddr::v4([10, 0, 2, 10], 40_000);
    let srv_addr = PeerAddr::v4([10, 0, 2, 15], 8443);

    let mut now_us = 1_000u64;
    let cid = client
        .connect(srv_addr, "metal.local".to_string(), now_us)
        .unwrap();
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );

    assert!(client.get(cid).unwrap().is_established());
    assert_eq!(client.get(cid).unwrap().negotiated_alpn(), Some(H3_ALPN));
    let srv_cid = server.conn_ids()[0];
    assert!(server.get(srv_cid).unwrap().is_established());
    // Verify per-core RSS CID encoding on server side.
    assert_eq!(
        server.get(srv_cid).unwrap().local_cid().decode_rss(),
        Some((2, 1))
    );

    // Open bidirectional stream, send 32 KiB, trigger 1-RTT KeyUpdate mid-flight, and send Datagram.
    let sid = client.get_mut(cid).unwrap().open_bidi_stream().unwrap();
    let payload: Vec<u8> = (0..32_768).map(|i| ((i * 53) ^ 0xA5) as u8).collect();
    client
        .get_mut(cid)
        .unwrap()
        .stream_send(sid, &payload[..16_384], false)
        .unwrap();
    client
        .get_mut(cid)
        .unwrap()
        .send_datagram(b"fast-quote".to_vec())
        .unwrap();
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );

    // Initiate 1-RTT KeyUpdate on client and send second 16 KiB + FIN.
    client.get_mut(cid).unwrap().initiate_key_update().unwrap();
    client
        .get_mut(cid)
        .unwrap()
        .stream_send(sid, &payload[16_384..], true)
        .unwrap();
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );

    let mut srv_rx = Vec::new();
    let mut got_dgram = false;
    let mut tmp = [0u8; 4096];
    while let Some(ev) = server.get_mut(srv_cid).unwrap().poll_event() {
        if let QuicEvent::DatagramReceived(d) = ev
            && d == b"fast-quote"
        {
            got_dgram = true;
        }
    }
    loop {
        let (n, fin) = server
            .get_mut(srv_cid)
            .unwrap()
            .stream_recv(sid, &mut tmp)
            .unwrap();
        srv_rx.extend_from_slice(&tmp[..n]);
        if fin {
            break;
        }
    }
    assert!(got_dgram);
    assert_eq!(srv_rx, payload);
}

#[test]
fn packet_loss_and_reordering_recovery_transfers_32k_cleanly() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto_s = Arc::new(SoftQuicCryptoProvider::new(b"loss-srv"));
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"loss-cli"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert.clone()]).unwrap());
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert),
    });

    let mut server = QuicEndpoint::new(
        QuicConfig::server(crypto_s, signer, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );
    let mut client = QuicEndpoint::new(
        QuicConfig::client(crypto_c, verifier, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );
    let cli_addr = PeerAddr::v4([127, 0, 0, 1], 51_000);
    let srv_addr = PeerAddr::v4([127, 0, 0, 1], 8443);

    let mut now_us = 10_000u64;
    let cid = client
        .connect(srv_addr, "metal.local".to_string(), now_us)
        .unwrap();
    // Drop every 7th datagram (~14% loss) + swap ordering during handshake AND transfer!
    for _ in 0..8 {
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            Some(7),
        );
        if client.get(cid).unwrap().is_established()
            && !server.conn_ids().is_empty()
            && server.get(server.conn_ids()[0]).unwrap().is_established()
        {
            break;
        }
    }
    assert!(client.get(cid).unwrap().is_established());
    let srv_cid = server.conn_ids()[0];
    assert!(server.get(srv_cid).unwrap().is_established());

    let sid = client.get_mut(cid).unwrap().open_bidi_stream().unwrap();
    let payload: Vec<u8> = (0..32_768).map(|i| ((i * 29) ^ 0x3C) as u8).collect();
    client
        .get_mut(cid)
        .unwrap()
        .stream_send(sid, &payload, true)
        .unwrap();

    let mut srv_rx = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut done = false;
    for _ in 0..25 {
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            Some(7),
        );
        if let Ok((n, fin)) = server.get_mut(srv_cid).unwrap().stream_recv(sid, &mut tmp) {
            srv_rx.extend_from_slice(&tmp[..n]);
            if fin {
                done = true;
                break;
            }
        }
    }
    assert!(
        done,
        "stream did not finish under 14% packet loss (got {} bytes)",
        srv_rx.len()
    );
    assert_eq!(srv_rx, payload);
}

#[test]
fn http3_end_to_end_multiplexed_requests_and_16k_bulk_response() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto_s = Arc::new(SoftQuicCryptoProvider::new(b"h3-srv"));
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"h3-cli"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert.clone()]).unwrap());
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert),
    });

    let mut server = QuicEndpoint::new(
        QuicConfig::server(crypto_s, signer, vec![H3_ALPN.to_vec()]),
        1,
        8,
    );
    let mut client = QuicEndpoint::new(
        QuicConfig::client(crypto_c, verifier, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );
    let cli_addr = PeerAddr::v4([10, 0, 2, 2], 55_000);
    let srv_addr = PeerAddr::v4([10, 0, 2, 15], 8443);

    let mut now_us = 1_000u64;
    let cid = client
        .connect(srv_addr, "metal.local".to_string(), now_us)
        .unwrap();
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );
    let srv_cid = server.conn_ids()[0];

    let mut h3_cli = H3Connection::new(false);
    let mut h3_srv = H3Connection::new(true);

    let s1 = h3_cli
        .send_request(
            client.get_mut(cid).unwrap(),
            "GET",
            "/health",
            "metal.local:8443",
            &[],
            &[],
            true,
        )
        .unwrap();
    let s2 = h3_cli
        .send_request(
            client.get_mut(cid).unwrap(),
            "GET",
            "/bench/bulk?bytes=16384",
            "metal.local:8443",
            &[],
            &[],
            true,
        )
        .unwrap();

    let bulk_body = vec![b'G'; 16_384];
    let mut resp1_status = 0u16;
    let mut resp1_body = Vec::new();
    let mut resp2_status = 0u16;
    let mut resp2_body = Vec::new();

    for _ in 0..10 {
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            None,
        );
        while let Some(ev) = h3_srv.poll(server.get_mut(srv_cid).unwrap()).unwrap() {
            if let H3Event::Request {
                stream_id,
                method,
                path,
                ..
            } = ev
            {
                assert_eq!(method, "GET");
                if path == "/health" {
                    h3_srv
                        .send_response(
                            server.get_mut(srv_cid).unwrap(),
                            stream_id,
                            200,
                            &[("content-type", "text/plain")],
                            b"ok h3\n",
                            true,
                        )
                        .unwrap();
                } else {
                    h3_srv
                        .send_response(
                            server.get_mut(srv_cid).unwrap(),
                            stream_id,
                            200,
                            &[("content-type", "application/octet-stream")],
                            &bulk_body,
                            true,
                        )
                        .unwrap();
                }
            }
        }
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            None,
        );
        while let Some(ev) = h3_cli.poll(client.get_mut(cid).unwrap()).unwrap() {
            match ev {
                H3Event::Response {
                    stream_id, status, ..
                } => {
                    if stream_id == s1 {
                        resp1_status = status;
                    } else if stream_id == s2 {
                        resp2_status = status;
                    }
                }
                H3Event::Data {
                    stream_id, data, ..
                } => {
                    if stream_id == s1 {
                        resp1_body.extend_from_slice(&data);
                    } else if stream_id == s2 {
                        resp2_body.extend_from_slice(&data);
                    }
                }
                _ => {}
            }
        }
        if resp1_body == b"ok h3\n" && resp2_body.len() == 16_384 {
            break;
        }
    }

    assert_eq!(resp1_status, 200);
    assert_eq!(resp1_body, b"ok h3\n");
    assert_eq!(resp2_status, 200);
    assert_eq!(resp2_body, bulk_body);
}

// ---------------------------------------------------------------------------
// Live Cross-Implementation Interop against real `quinn-proto` (rustls + ring)
// ---------------------------------------------------------------------------

struct PreferChaChaProvider(SoftQuicCryptoProvider);

impl QuicCryptoProvider for PreferChaChaProvider {
    fn preferred_suites(&self) -> &[QuicCipherSuite] {
        &[
            QuicCipherSuite::ChaCha20Poly1305Sha256,
            QuicCipherSuite::Aes128GcmSha256,
        ]
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.0.sha256(data)
    }
    fn hmac_sha256(&self, key: &[u8], first: &[u8], second: &[u8]) -> [u8; 32] {
        self.0.hmac_sha256(key, first, second)
    }
    fn aead_key(&self, suite: QuicCipherSuite, key: &[u8]) -> Box<dyn quic_core::QuicAeadKey> {
        self.0.aead_key(suite, key)
    }
    fn hp_key(
        &self,
        suite: QuicCipherSuite,
        hp_key: &[u8],
    ) -> Box<dyn quic_core::QuicHeaderProtectionKey> {
        self.0.hp_key(suite, hp_key)
    }
    fn fill_random(&self, dst: &mut [u8]) {
        self.0.fill_random(dst)
    }
}

fn run_quinn_client_vs_quic_core_server(
    provider: Arc<dyn QuicCryptoProvider>,
    expect_suite: QuicCipherSuite,
) {
    let (cert_der, pkcs8_der) = generate_ed25519_cert();
    let signer =
        Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8_der, vec![cert_der.clone()]).unwrap());
    let srv_cfg = QuicConfig::server(provider, signer, vec![H3_ALPN.to_vec()]);
    let mut core_srv = QuicEndpoint::new(srv_cfg, 0, 8);

    // Real quinn-proto client trusting our Ed25519 X.509 certificate!
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_der))
        .expect("add root cert");
    #[allow(deprecated)]
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(ring_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![H3_ALPN.to_vec()];
    let quinn_crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls_cli).unwrap();
    let quinn_cli_cfg = quinn_proto::ClientConfig::new(Arc::new(quinn_crypto));

    let mut quinn_ep = quinn_proto::Endpoint::new(
        Arc::new(quinn_proto::EndpointConfig::default()),
        None,
        false,
        None,
    );

    let base_instant = Instant::now();
    let mut now_us = 1_000u64;
    let srv_sock = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), 8443);
    let cli_peer = PeerAddr::v4([10, 0, 2, 2], 44_444);
    let (_ch, mut q_conn) = quinn_ep
        .connect(base_instant, quinn_cli_cfg, srv_sock, "metal.local")
        .expect("quinn connect");

    let mut q_buf = Vec::new();
    let mut s_buf = vec![0u8; 1500];
    let mut sent_req = false;
    let mut q_sid = None;
    let req_payload: Vec<u8> = (0usize..16_384)
        .map(|i| (i.wrapping_mul(17) ^ 0x55) as u8)
        .collect();
    let mut q_rx = Vec::new();
    let mut s_rx = Vec::new();
    let mut s_replied = false;

    for _ in 0..120 {
        let q_now = base_instant + Duration::from_micros(now_us);

        // Drain quinn client -> quic-core server.
        loop {
            q_buf.clear();
            let Some(tx) = q_conn.poll_transmit(q_now, 1, &mut q_buf) else {
                break;
            };
            let _ = tx;
            core_srv
                .recv_datagram(now_us, cli_peer, &mut q_buf)
                .expect("core_srv recv");
        }
        while let Some(ev) = q_conn.poll_endpoint_events() {
            let _ = quinn_ep.handle_event(_ch, ev);
        }
        while let Some(ev) = q_conn.poll() {
            if let quinn_proto::Event::Connected = ev
                && !sent_req
            {
                sent_req = true;
                let sid = q_conn.streams().open(quinn_proto::Dir::Bi).unwrap();
                let mut s = q_conn.send_stream(sid);
                let mut off = 0;
                while off < req_payload.len() {
                    off += s.write(&req_payload[off..]).unwrap();
                }
                s.finish().unwrap();
                q_sid = Some(sid);
            }
        }

        // Read on quic-core server and echo back reversed bytes.
        if let Some(&scid) = core_srv.conn_ids().first() {
            let conn = core_srv.get_mut(scid).unwrap();
            let mut tmp = [0u8; 4096];
            if let Ok((n, fin)) = conn.stream_recv(0, &mut tmp) {
                s_rx.extend_from_slice(&tmp[..n]);
                if fin && !s_replied {
                    s_replied = true;
                    let mut reply = s_rx.clone();
                    reply.reverse();
                    conn.stream_send(0, &reply, true).unwrap();
                }
            }
        }

        // Drain quic-core server -> quinn client.
        while let Some((_, _, n)) = core_srv.poll_transmit(now_us, &mut s_buf) {
            let bytes = bytes::BytesMut::from(&s_buf[..n]);
            let mut resp_buf = Vec::new();
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                quinn_ep.handle(q_now, srv_sock, None, None, bytes, &mut resp_buf)
            {
                q_conn.handle_event(ce);
            }
        }

        // Read echo on quinn client.
        if let Some(sid) = q_sid {
            let mut rs = q_conn.recv_stream(sid);
            if let Ok(mut chunks) = rs.read(true) {
                while let Ok(Some(ch)) = chunks.next(4096) {
                    q_rx.extend_from_slice(&ch.bytes);
                }
            }
        }

        if q_rx.len() == req_payload.len() {
            break;
        }
        now_us += 1_000;
        core_srv.handle_timeout(now_us);
        if let Some(t) = q_conn.poll_timeout()
            && base_instant + Duration::from_micros(now_us) >= t
        {
            q_conn.handle_timeout(base_instant + Duration::from_micros(now_us));
        }
    }

    assert_eq!(s_rx, req_payload, "quinn->quic-core payload mismatch");
    let mut expected_reply = req_payload;
    expected_reply.reverse();
    assert_eq!(q_rx, expected_reply, "quic-core->quinn echo mismatch");
    let scid = core_srv.conn_ids()[0];
    assert_eq!(core_srv.get(scid).unwrap().cipher_suite(), expect_suite);
}

#[test]
fn interop_quinn_client_vs_quic_core_server_aes128_gcm_and_chacha20() {
    run_quinn_client_vs_quic_core_server(
        Arc::new(SoftQuicCryptoProvider::new(b"quinn-aes")),
        QuicCipherSuite::Aes128GcmSha256,
    );
    run_quinn_client_vs_quic_core_server(
        Arc::new(PreferChaChaProvider(SoftQuicCryptoProvider::new(
            b"quinn-chacha",
        ))),
        QuicCipherSuite::ChaCha20Poly1305Sha256,
    );
}

#[test]
fn interop_quic_core_client_vs_quinn_server() {
    let (cert_der, pkcs8_der) = generate_ed25519_cert();

    // Real quinn-proto server with Ed25519 cert.
    #[allow(deprecated)]
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_srv = rustls::ServerConfig::builder_with_provider(ring_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
        )
        .unwrap();
    tls_srv.alpn_protocols = vec![H3_ALPN.to_vec()];
    let q_srv_crypto = quinn_proto::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
    let q_srv_cfg = Arc::new(quinn_proto::ServerConfig::with_crypto(Arc::new(
        q_srv_crypto,
    )));
    let mut quinn_ep = quinn_proto::Endpoint::new(
        Arc::new(quinn_proto::EndpointConfig::default()),
        Some(q_srv_cfg),
        false,
        None,
    );

    // Our pure #![no_std] quic-core client!
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"core-cli-vs-quinn"));
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert_der),
    });
    let cli_cfg = QuicConfig::client(crypto_c, verifier, vec![H3_ALPN.to_vec()]);
    let mut core_cli = QuicConnection::new_client(
        cli_cfg,
        quic_core::Cid::encode_rss(0, 1, [1, 2, 3, 4]),
        "metal.local".to_string(),
        1_000,
    )
    .unwrap();

    let base_instant = Instant::now();
    let mut now_us = 1_000u64;
    let cli_sock = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)), 52_000);
    let mut q_conn: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;

    let mut c_buf = vec![0u8; 1500];
    let mut q_buf = Vec::new();
    let payload: Vec<u8> = (0..16_384).map(|i| ((i * 31) ^ 0x99) as u8).collect();
    let mut cli_sent = false;
    let mut q_sid: Option<quinn_proto::StreamId> = None;
    let mut q_rx = Vec::new();
    let mut q_replied = false;
    let mut cli_rx = Vec::new();

    for _ in 0..120 {
        let q_now = base_instant + Duration::from_micros(now_us);

        // Drain quic-core client -> quinn server.
        while let Some(n) = core_cli.poll_transmit(now_us, &mut c_buf) {
            let bytes = bytes::BytesMut::from(&c_buf[..n]);
            let mut resp_buf = Vec::new();
            if let Some(ev) = quinn_ep.handle(q_now, cli_sock, None, None, bytes, &mut resp_buf) {
                match ev {
                    quinn_proto::DatagramEvent::NewConnection(inc) => {
                        let (h, c) = quinn_ep.accept(inc, q_now, &mut resp_buf, None).unwrap();
                        q_conn = Some((h, c));
                    }
                    quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                        if let Some((_, ref mut c)) = q_conn {
                            c.handle_event(ce);
                        }
                    }
                    quinn_proto::DatagramEvent::Response(_) => {}
                }
            }
        }

        // Drive quinn server -> quic-core client.
        if let Some((h, ref mut c)) = q_conn {
            while let Some(ev) = c.poll_endpoint_events() {
                let _ = quinn_ep.handle_event(h, ev);
            }
            while let Some(_ev) = c.poll() {}

            if q_sid.is_none() {
                q_sid = c.streams().accept(quinn_proto::Dir::Bi);
            }
            if let Some(sid) = q_sid {
                if let Ok(mut chunks) = c.recv_stream(sid).read(true) {
                    while let Ok(Some(ch)) = chunks.next(4096) {
                        q_rx.extend_from_slice(&ch.bytes);
                    }
                }
                if q_rx.len() == payload.len() && !q_replied {
                    q_replied = true;
                    let mut reply = q_rx.clone();
                    reply.reverse();
                    let mut ss = c.send_stream(sid);
                    let mut off = 0;
                    while off < reply.len() {
                        off += ss.write(&reply[off..]).unwrap();
                    }
                    ss.finish().unwrap();
                }
            }

            loop {
                q_buf.clear();
                let Some(_) = c.poll_transmit(q_now, 1, &mut q_buf) else {
                    break;
                };
                core_cli.recv_datagram(now_us, &mut q_buf).unwrap();
            }
        }

        if core_cli.is_established() && !cli_sent {
            cli_sent = true;
            let sid = core_cli.open_bidi_stream().unwrap();
            assert_eq!(sid, 0);
            core_cli.stream_send(sid, &payload, true).unwrap();
        }
        let mut tmp = [0u8; 4096];
        if cli_sent && let Ok((n, fin)) = core_cli.stream_recv(0, &mut tmp) {
            cli_rx.extend_from_slice(&tmp[..n]);
            if fin {
                break;
            }
        }

        now_us += 1_000;
        core_cli.handle_timeout(now_us);
    }

    assert!(core_cli.is_established());
    assert_eq!(q_rx, payload);
    let mut expected = payload;
    expected.reverse();
    assert_eq!(cli_rx, expected);
}

#[test]
fn hostile_input_fuzz_20k_never_panics() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto = Arc::new(SoftQuicCryptoProvider::new(b"fuzz-seed"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert]).unwrap());
    let mut ep = QuicEndpoint::new(
        QuicConfig::server(crypto, signer, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );
    let peer = PeerAddr::v4([192, 0, 2, 1], 12_345);

    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u8 = || -> u8 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng & 0xFF) as u8
    };

    let mut buf = [0u8; 160];
    for iter in 0..20_000usize {
        let len = (iter % 159) + 1;
        for b in &mut buf[..len] {
            *b = next_u8();
        }
        let slice = &mut buf[..len];
        let _ = parse_raw_header(slice, 8);
        let _ = decode_frame(slice);
        let _ = TransportParameters::decode(slice, (iter & 1) == 0);
        let _ = decode_qpack_header_block(slice);
        let _ = huffman_decode(slice);
        let _ = ep.recv_datagram((iter as u64) * 100, peer, slice);
    }
}

#[test]
fn interop_live_curl_http3_ngtcp2_nghttp3() {
    let Ok(ver) = std::process::Command::new("curl").arg("--version").output() else {
        return;
    };
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    if !ver_str.contains("HTTP3") {
        return;
    }

    let sock = match std::net::UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("SKIPPED: UDP bind blocked by sandbox ({e})");
            return;
        }
        Err(e) => panic!("bind UDP loopback failed: {e}"),
    };
    let port = sock.local_addr().unwrap().port();
    sock.set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();

    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto = Arc::new(SoftQuicCryptoProvider::new(b"curl-h3-seed"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert]).unwrap());
    let mut ep = QuicEndpoint::new(
        QuicConfig::server(crypto, signer, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv_thread = std::thread::spawn(move || {
        let t0 = Instant::now();
        let mut h3_map = std::collections::BTreeMap::<quic_core::ConnId, H3Connection>::new();
        let mut rx_buf = [0u8; 2048];
        let mut tx_buf = [0u8; 1500];
        let bulk = vec![b'H'; 16_384];

        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            let now_us = t0.elapsed().as_micros() as u64;
            match sock.recv_from(&mut rx_buf) {
                Ok((n, src)) => {
                    let SocketAddr::V4(v4) = src else {
                        continue;
                    };
                    let peer = PeerAddr::v4(v4.ip().octets(), v4.port());
                    if let Ok(Some(cid)) = ep.recv_datagram(now_us, peer, &mut rx_buf[..n])
                        && let Some(conn) = ep.get_mut(cid)
                    {
                        let h3 = h3_map.entry(cid).or_insert_with(|| H3Connection::new(true));
                        while let Ok(Some(ev)) = h3.poll(conn) {
                            if let H3Event::Request {
                                stream_id, path, ..
                            } = ev
                            {
                                if path == "/health" {
                                    let _ = h3.send_response(
                                        conn,
                                        stream_id,
                                        200,
                                        &[("content-type", "text/plain")],
                                        b"ok quic-core h3\n",
                                        true,
                                    );
                                } else if path.starts_with("/bench/bulk") {
                                    let _ = h3.send_response(
                                        conn,
                                        stream_id,
                                        200,
                                        &[("content-type", "application/octet-stream")],
                                        &bulk,
                                        true,
                                    );
                                }
                            }
                        }
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }

            let now_us = t0.elapsed().as_micros() as u64;
            ep.handle_timeout(now_us);
            while let Some((_, peer, n)) = ep.poll_transmit(now_us, &mut tx_buf) {
                let dst =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(peer.as_v4().unwrap())), peer.port);
                let _ = sock.send_to(&tx_buf[..n], dst);
            }
        }
    });

    // 1. Live curl --http3-only GET /health
    let out1 = std::process::Command::new("curl")
        .args([
            "--noproxy",
            "*",
            "--http3-only",
            "-k",
            "-sS",
            "--max-time",
            "5",
            &format!("https://127.0.0.1:{port}/health"),
        ])
        .output()
        .expect("spawn curl /health");

    // 2. Live curl --http3-only GET /bench/bulk?bytes=16384
    let out2 = std::process::Command::new("curl")
        .args([
            "--noproxy",
            "*",
            "--http3-only",
            "-k",
            "-sS",
            "--max-time",
            "5",
            &format!("https://127.0.0.1:{port}/bench/bulk?bytes=16384"),
        ])
        .output()
        .expect("spawn curl /bench/bulk");

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    srv_thread.join().unwrap();

    assert!(
        out1.status.success(),
        "curl /health failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(out1.stdout, b"ok quic-core h3\n");

    assert!(
        out2.status.success(),
        "curl /bench/bulk failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(out2.stdout.len(), 16_384);
    assert!(out2.stdout.iter().all(|&b| b == b'H'));
    eprintln!(
        "PASS: live curl --http3-only (ngtcp2 + nghttp3 + OpenSSL) verified /health and 16 KiB bulk!"
    );
}

#[test]
fn http3_keepalive_300_sequential_requests_reaps_streams_and_replenishes_max_streams() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto_s = Arc::new(SoftQuicCryptoProvider::new(b"ka-srv"));
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"ka-cli"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert.clone()]).unwrap());
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert),
    });

    let mut server = QuicEndpoint::new(
        QuicConfig::server(crypto_s, signer, vec![H3_ALPN.to_vec()]),
        1,
        8,
    );
    let mut client = QuicEndpoint::new(
        QuicConfig::client(crypto_c, verifier, vec![H3_ALPN.to_vec()]),
        0,
        8,
    );
    let cli_addr = PeerAddr::v4([10, 0, 2, 2], 56_000);
    let srv_addr = PeerAddr::v4([10, 0, 2, 15], 8443);

    let mut now_us = 1_000u64;
    let cid = client
        .connect(srv_addr, "metal.local".to_string(), now_us)
        .unwrap();
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );
    let srv_cid = server.conn_ids()[0];

    let mut h3_cli = H3Connection::new(false);
    let mut h3_srv = H3Connection::new(true);

    // 300 sequential HTTP/3 requests on a single connection (> 2x initial_max_streams_bidi=128).
    for i in 0..300u32 {
        let sid = h3_cli
            .send_request(
                client.get_mut(cid).unwrap(),
                "GET",
                "/health",
                "metal.local:8443",
                &[],
                &[],
                true,
            )
            .unwrap_or_else(|e| panic!("request {i} failed: {e:?}"));

        let mut got_resp = false;
        let mut resp_body = Vec::new();
        for _ in 0..10 {
            drive_pair(
                &mut client,
                &mut server,
                cli_addr,
                srv_addr,
                &mut now_us,
                None,
            );
            while let Some(ev) = h3_srv.poll(server.get_mut(srv_cid).unwrap()).unwrap() {
                if let H3Event::Request { stream_id, .. } = ev {
                    h3_srv
                        .send_response(
                            server.get_mut(srv_cid).unwrap(),
                            stream_id,
                            200,
                            &[("content-type", "text/plain")],
                            b"ok",
                            true,
                        )
                        .unwrap();
                }
            }
            drive_pair(
                &mut client,
                &mut server,
                cli_addr,
                srv_addr,
                &mut now_us,
                None,
            );
            while let Some(ev) = h3_cli.poll(client.get_mut(cid).unwrap()).unwrap() {
                match ev {
                    H3Event::Response {
                        stream_id, status, ..
                    } if stream_id == sid => {
                        assert_eq!(status, 200);
                    }
                    H3Event::Data {
                        stream_id,
                        data,
                        fin,
                    } if stream_id == sid => {
                        resp_body.extend_from_slice(&data);
                        if fin {
                            got_resp = true;
                        }
                    }
                    H3Event::Finished(stream_id) if stream_id == sid => {
                        got_resp = true;
                    }
                    _ => {}
                }
            }
            if got_resp {
                break;
            }
        }
        assert!(got_resp, "missing response on keep-alive iteration {i}");
        assert_eq!(resp_body, b"ok");
    }

    // One final quiet exchange so final ACKs reap the last stream.
    drive_pair(
        &mut client,
        &mut server,
        cli_addr,
        srv_addr,
        &mut now_us,
        None,
    );
    // Only the HTTP/3 unidirectional control streams remain active (no leaked bidi streams!).
    assert!(
        server.get(srv_cid).unwrap().active_stream_count() <= 6,
        "server leaked finished streams: {}",
        server.get(srv_cid).unwrap().active_stream_count()
    );
    assert!(
        client.get(cid).unwrap().active_stream_count() <= 6,
        "client leaked finished streams: {}",
        client.get(cid).unwrap().active_stream_count()
    );
}

#[test]
fn endpoint_evicts_draining_slots_under_rapid_handshake_churn() {
    let (cert, pkcs8) = generate_ed25519_cert();
    let crypto_s = Arc::new(SoftQuicCryptoProvider::new(b"churn-srv"));
    let crypto_c = Arc::new(SoftQuicCryptoProvider::new(b"churn-cli"));
    let signer = Arc::new(Ed25519TlsSigner::from_pkcs8_der(&pkcs8, vec![cert.clone()]).unwrap());
    let verifier = Arc::new(Ed25519LeafCertVerifier {
        pinned_leaf_der: Some(cert),
    });

    // Server capped at max_connections=2 must still accept 10 back-to-back
    // handshakes + CONNECTION_CLOSE cycles without stalling on draining timers.
    let mut server = QuicEndpoint::new(
        QuicConfig::server(crypto_s, signer, vec![H3_ALPN.to_vec()]),
        0,
        2,
    );
    let srv_addr = PeerAddr::v4([10, 0, 2, 15], 8443);
    let mut now_us = 1_000u64;

    for i in 0..10u16 {
        let mut client = QuicEndpoint::new(
            QuicConfig::client(
                Arc::clone(&crypto_c) as Arc<dyn QuicCryptoProvider>,
                Arc::clone(&verifier) as Arc<dyn quic_core::Tls13CertVerifier>,
                vec![H3_ALPN.to_vec()],
            ),
            0,
            2,
        );
        let cli_addr = PeerAddr::v4([10, 0, 2, 2], 40_000 + i);
        let cid = client
            .connect(srv_addr, "metal.local".to_string(), now_us)
            .unwrap();
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            None,
        );
        assert!(
            client.get(cid).unwrap().is_established(),
            "handshake {i} failed to establish under max_connections=2"
        );
        client.get_mut(cid).unwrap().close(true, 0, b"done", now_us);
        drive_pair(
            &mut client,
            &mut server,
            cli_addr,
            srv_addr,
            &mut now_us,
            None,
        );
    }
    assert!(server.connection_count() <= 2);
}
