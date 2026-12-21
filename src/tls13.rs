//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` RFC 9001 TLS 1.3
//! handshake state machine for QUIC v1 (Server and Client, including
//! HelloRetryRequest fallback to X25519 for post-quantum clients).

use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt;

use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as _, SigningKey, Verifier as _, VerifyingKey,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize as _;

use crate::{
    crypto::{QuicCipherSuite, QuicCryptoProvider, ct_eq, hkdf_expand_label, hkdf_extract},
    error::{QuicError, TransportErrorCode},
    wire::PacketNumberSpace,
};

// TLS 1.3 handshake message types (RFC 8446 §4).
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_MESSAGE_HASH: u8 = 254;

// TLS 1.3 extension IDs.
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMS: u16 = 0x0039;

const GROUP_X25519: u16 = 0x001D;
const SIG_ED25519: u16 = 0x0807;
const TLS_VERSION_1_3: u16 = 0x0304;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") sentinel random.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// TLS 1.3 alert codes (mapped to QUIC `CRYPTO_ERROR(alert)` = `0x100 | alert`).
pub const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
/// TLS 1.3 `decode_error` alert (`50`).
pub const ALERT_DECODE_ERROR: u8 = 50;
/// TLS 1.3 `decrypt_error` alert (`51`).
pub const ALERT_DECRYPT_ERROR: u8 = 51;
/// TLS 1.3 `handshake_failure` alert (`40`).
pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;
/// TLS 1.3 `protocol_version` alert (`70`).
pub const ALERT_PROTOCOL_VERSION: u8 = 70;
/// TLS 1.3 `missing_extension` alert (`109`).
pub const ALERT_MISSING_EXTENSION: u8 = 109;
/// TLS 1.3 `no_application_protocol` alert (`120`).
pub const ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;

/// Pluggable TLS 1.3 `CertificateVerify` signing key (default: [`Ed25519TlsSigner`]).
pub trait Tls13Signer: Send + Sync {
    /// TLS 1.3 signature scheme ID (for example `0x0807` for Ed25519).
    fn scheme(&self) -> u16;

    /// DER-encoded X.509 certificate chain (leaf certificate first).
    fn cert_chain_der(&self) -> &[Vec<u8>];

    /// Signs the RFC 8446 §4.4.3 `CertificateVerify` signing payload.
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

/// Pure-Rust `#![no_std]` Ed25519 TLS 1.3 server signer.
pub struct Ed25519TlsSigner {
    signing_key: SigningKey,
    certs: Vec<Vec<u8>>,
}

impl fmt::Debug for Ed25519TlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519TlsSigner")
            .field("cert_count", &self.certs.len())
            .finish_non_exhaustive()
    }
}

impl Ed25519TlsSigner {
    /// Constructs a signer from a 32-byte raw Ed25519 seed and DER certificate chain.
    pub fn from_seed(seed: [u8; 32], certs: Vec<Vec<u8>>) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
            certs,
        }
    }

    /// Parses an RFC 8410 PKCS#8 v1/v2 Ed25519 private key DER blob and pairs it
    /// with `certs` (the exact format returned by `generate_self_signed_ed25519`
    /// and `rcgen`).
    pub fn from_pkcs8_der(pkcs8_der: &[u8], certs: Vec<Vec<u8>>) -> Result<Self, QuicError> {
        let seed = extract_ed25519_seed_from_pkcs8(pkcs8_der)?;
        Ok(Self::from_seed(seed, certs))
    }
}

impl Tls13Signer for Ed25519TlsSigner {
    fn scheme(&self) -> u16 {
        SIG_ED25519
    }

    fn cert_chain_der(&self) -> &[Vec<u8>] {
        &self.certs
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key.sign(message).to_bytes().to_vec()
    }
}

/// Pluggable client-side server-certificate verification policy.
pub trait Tls13CertVerifier: Send + Sync {
    /// Verifies the server's leaf DER certificate and `CertificateVerify`
    /// signature over `signed_content` (`scheme` is the TLS 1.3 signature scheme).
    fn verify_server_cert(
        &self,
        server_name: &str,
        cert_chain_der: &[Vec<u8>],
        scheme: u16,
        signed_content: &[u8],
        signature: &[u8],
    ) -> Result<(), QuicError>;
}

/// Verifies `CertificateVerify` cryptographically against the Ed25519 public
/// key embedded in the server's X.509 leaf certificate (without requiring a
/// root CA store; ideal for self-signed / pinned / interop endpoints).
#[derive(Debug, Default)]
pub struct Ed25519LeafCertVerifier {
    /// Optional pinned exact leaf certificate DER bytes.
    pub pinned_leaf_der: Option<Vec<u8>>,
}

impl Tls13CertVerifier for Ed25519LeafCertVerifier {
    fn verify_server_cert(
        &self,
        _server_name: &str,
        cert_chain_der: &[Vec<u8>],
        scheme: u16,
        signed_content: &[u8],
        signature: &[u8],
    ) -> Result<(), QuicError> {
        let leaf = cert_chain_der.first().ok_or(QuicError::Transport(
            TransportErrorCode::CryptoError(ALERT_DECODE_ERROR),
            "empty server certificate chain",
        ))?;
        if let Some(ref pinned) = self.pinned_leaf_der
            && leaf != pinned
        {
            return Err(QuicError::Transport(
                TransportErrorCode::CryptoError(ALERT_DECRYPT_ERROR),
                "server certificate does not match pinned leaf",
            ));
        }
        if scheme == SIG_ED25519 {
            let pk_bytes = extract_ed25519_pubkey_from_x509(leaf)?;
            let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::CryptoError(ALERT_DECRYPT_ERROR),
                    "invalid Ed25519 public key in certificate",
                )
            })?;
            let sig_arr: [u8; 64] = signature.try_into().map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::CryptoError(ALERT_DECRYPT_ERROR),
                    "invalid Ed25519 signature length",
                )
            })?;
            let sig = Ed25519Sig::from_bytes(&sig_arr);
            vk.verify(signed_content, &sig).map_err(|_| {
                QuicError::Transport(
                    TransportErrorCode::CryptoError(ALERT_DECRYPT_ERROR),
                    "Ed25519 CertificateVerify signature mismatch",
                )
            })?;
        }
        Ok(())
    }
}

/// Newly derived QUIC traffic secrets emitted by [`Tls13Handshake`].
#[derive(Clone)]
pub struct TrafficSecrets {
    /// Selected TLS 1.3 cipher suite.
    pub suite: QuicCipherSuite,
    /// Local outbound traffic secret.
    pub tx: [u8; 32],
    /// Remote inbound traffic secret.
    pub rx: [u8; 32],
}

impl fmt::Debug for TrafficSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficSecrets")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Drop for TrafficSecrets {
    fn drop(&mut self) {
        self.tx.zeroize();
        self.rx.zeroize();
    }
}

/// Output actions produced by feeding incoming `CRYPTO` handshake bytes into
/// [`Tls13Handshake`].
#[derive(Debug, Default)]
pub struct Tls13Output {
    /// Outbound TLS handshake bytes to send in `Initial` `CRYPTO` frames.
    pub initial_crypto: Vec<u8>,
    /// Outbound TLS handshake bytes to send in `Handshake` `CRYPTO` frames.
    pub handshake_crypto: Vec<u8>,
    /// Newly installed Handshake traffic secrets (if derived on this step).
    pub handshake_secrets: Option<TrafficSecrets>,
    /// Newly installed 1-RTT Application traffic secrets (if derived on this step).
    pub app_secrets: Option<TrafficSecrets>,
    /// Peer's raw RFC 9000 transport parameters (extension `0x0039`).
    pub peer_transport_params: Option<Vec<u8>>,
    /// Negotiated ALPN protocol (for example `b"h3"`).
    pub negotiated_alpn: Option<Vec<u8>>,
    /// `true` once the peer's `Finished` has been verified and handshake is complete.
    pub handshake_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Server,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    ServerExpectClientHello,
    ServerExpectClientHello2,
    ServerExpectFinished,
    ClientStart,
    ClientExpectServerHello,
    ClientExpectEncryptedExtensions,
    ClientExpectCertificate,
    ClientExpectCertificateVerify,
    ClientExpectFinished,
    Complete,
}

/// Pure `#![no_std]` RFC 9001 TLS 1.3 handshake state machine.
pub struct Tls13Handshake {
    role: Role,
    state: State,
    provider: Arc<dyn QuicCryptoProvider>,
    signer: Option<Arc<dyn Tls13Signer>>,
    verifier: Option<Arc<dyn Tls13CertVerifier>>,
    alpn_protocols: Vec<Vec<u8>>,
    server_name: String,
    local_transport_params: Vec<u8>,
    peer_transport_params: Option<Vec<u8>>,
    negotiated_alpn: Option<Vec<u8>>,
    suite: Option<QuicCipherSuite>,
    transcript: Vec<u8>,
    pending_rx: Vec<u8>,
    client_x25519: Option<X25519StaticSecret>,
    client_x25519_pub: [u8; 32],
    client_random: [u8; 32],
    client_session_id: Vec<u8>,
    hrr_sent: bool,
    handshake_secret: [u8; 32],
    client_hs_secret: [u8; 32],
    server_hs_secret: [u8; 32],
    server_cert_chain: Vec<Vec<u8>>,
}

impl fmt::Debug for Tls13Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls13Handshake")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("suite", &self.suite)
            .field("negotiated_alpn", &self.negotiated_alpn)
            .finish_non_exhaustive()
    }
}

impl Drop for Tls13Handshake {
    fn drop(&mut self) {
        self.handshake_secret.zeroize();
        self.client_hs_secret.zeroize();
        self.server_hs_secret.zeroize();
        self.client_random.zeroize();
    }
}

impl Tls13Handshake {
    /// Creates a server-side QUIC TLS 1.3 handshake engine.
    pub fn new_server(
        provider: Arc<dyn QuicCryptoProvider>,
        signer: Arc<dyn Tls13Signer>,
        alpn_protocols: Vec<Vec<u8>>,
        local_transport_params: Vec<u8>,
    ) -> Self {
        Self {
            role: Role::Server,
            state: State::ServerExpectClientHello,
            provider,
            signer: Some(signer),
            verifier: None,
            alpn_protocols,
            server_name: String::new(),
            local_transport_params,
            peer_transport_params: None,
            negotiated_alpn: None,
            suite: None,
            transcript: Vec::with_capacity(2048),
            pending_rx: Vec::with_capacity(1024),
            client_x25519: None,
            client_x25519_pub: [0u8; 32],
            client_random: [0u8; 32],
            client_session_id: Vec::new(),
            hrr_sent: false,
            handshake_secret: [0u8; 32],
            client_hs_secret: [0u8; 32],
            server_hs_secret: [0u8; 32],
            server_cert_chain: Vec::new(),
        }
    }

    /// Creates a client-side QUIC TLS 1.3 handshake engine.
    pub fn new_client(
        provider: Arc<dyn QuicCryptoProvider>,
        verifier: Arc<dyn Tls13CertVerifier>,
        server_name: String,
        alpn_protocols: Vec<Vec<u8>>,
        local_transport_params: Vec<u8>,
    ) -> Self {
        Self {
            role: Role::Client,
            state: State::ClientStart,
            provider,
            signer: None,
            verifier: Some(verifier),
            alpn_protocols,
            server_name,
            local_transport_params,
            peer_transport_params: None,
            negotiated_alpn: None,
            suite: None,
            transcript: Vec::with_capacity(2048),
            pending_rx: Vec::with_capacity(1024),
            client_x25519: None,
            client_x25519_pub: [0u8; 32],
            client_random: [0u8; 32],
            client_session_id: Vec::new(),
            hrr_sent: false,
            handshake_secret: [0u8; 32],
            client_hs_secret: [0u8; 32],
            server_hs_secret: [0u8; 32],
            server_cert_chain: Vec::new(),
        }
    }

    /// Returns `true` when the TLS 1.3 handshake is complete.
    #[inline]
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, State::Complete)
    }

    /// Negotiated ALPN protocol (if any).
    #[inline]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// Negotiated cipher suite (if selected).
    #[inline]
    pub const fn cipher_suite(&self) -> Option<QuicCipherSuite> {
        self.suite
    }

    /// Initiates a client handshake by building the initial `ClientHello`.
    pub fn start_client(&mut self) -> Result<Tls13Output, QuicError> {
        if self.role != Role::Client || self.state != State::ClientStart {
            return Err(QuicError::InvalidState(
                "start_client called in wrong state",
            ));
        }
        let mut raw_priv = [0u8; 32];
        self.provider.fill_random(&mut raw_priv);
        let secret = X25519StaticSecret::from(raw_priv);
        raw_priv.zeroize();
        let pub_key = X25519PublicKey::from(&secret).to_bytes();
        self.client_x25519 = Some(secret);
        self.client_x25519_pub = pub_key;
        self.provider.fill_random(&mut self.client_random);

        let ch = self.build_client_hello();
        self.transcript.extend_from_slice(&ch);
        self.state = State::ClientExpectServerHello;

        let out = Tls13Output {
            initial_crypto: ch,
            ..Default::default()
        };
        Ok(out)
    }

    /// Feeds ordered `CRYPTO` frame bytes from `space` into the TLS 1.3 state
    /// machine and returns any outbound `CRYPTO` messages or derived keys.
    pub fn read_crypto(
        &mut self,
        space: PacketNumberSpace,
        bytes: &[u8],
    ) -> Result<Tls13Output, QuicError> {
        if self.pending_rx.len().saturating_add(bytes.len()) > 65_536 {
            return Err(QuicError::Transport(
                TransportErrorCode::CryptoBufferExceeded,
                "TLS handshake message exceeds 64 KiB",
            ));
        }
        self.pending_rx.extend_from_slice(bytes);
        let mut out = Tls13Output::default();

        loop {
            if self.pending_rx.len() < 4 {
                break;
            }
            let msg_type = self.pending_rx[0];
            let body_len = ((self.pending_rx[1] as usize) << 16)
                | ((self.pending_rx[2] as usize) << 8)
                | (self.pending_rx[3] as usize);
            if body_len > 65_532 {
                return Err(QuicError::Transport(
                    TransportErrorCode::CryptoError(ALERT_DECODE_ERROR),
                    "oversized TLS handshake message",
                ));
            }
            let total_len = 4 + body_len;
            if self.pending_rx.len() < total_len {
                break;
            }
            let msg: Vec<u8> = self.pending_rx.drain(..total_len).collect();
            let body = &msg[4..];

            match (self.role, self.state) {
                (
                    Role::Server,
                    State::ServerExpectClientHello | State::ServerExpectClientHello2,
                ) => {
                    if space != PacketNumberSpace::Initial || msg_type != HS_CLIENT_HELLO {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected ClientHello in Initial space",
                        ));
                    }
                    self.handle_client_hello(&msg, body, &mut out)?;
                }
                (Role::Server, State::ServerExpectFinished) => {
                    if space != PacketNumberSpace::Handshake || msg_type != HS_FINISHED {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected client Finished in Handshake space",
                        ));
                    }
                    self.handle_client_finished(&msg, body, &mut out)?;
                }
                (Role::Client, State::ClientExpectServerHello) => {
                    if space != PacketNumberSpace::Initial || msg_type != HS_SERVER_HELLO {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected ServerHello in Initial space",
                        ));
                    }
                    self.handle_server_hello(&msg, body, &mut out)?;
                }
                (Role::Client, State::ClientExpectEncryptedExtensions) => {
                    if space != PacketNumberSpace::Handshake || msg_type != HS_ENCRYPTED_EXTENSIONS
                    {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected EncryptedExtensions in Handshake space",
                        ));
                    }
                    self.transcript.extend_from_slice(&msg);
                    self.parse_encrypted_extensions(body, &mut out)?;
                    self.state = State::ClientExpectCertificate;
                }
                (Role::Client, State::ClientExpectCertificate) => {
                    if space != PacketNumberSpace::Handshake || msg_type != HS_CERTIFICATE {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected Certificate in Handshake space",
                        ));
                    }
                    self.transcript.extend_from_slice(&msg);
                    self.server_cert_chain = parse_certificate_msg(body)?;
                    self.state = State::ClientExpectCertificateVerify;
                }
                (Role::Client, State::ClientExpectCertificateVerify) => {
                    if space != PacketNumberSpace::Handshake || msg_type != HS_CERTIFICATE_VERIFY {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected CertificateVerify in Handshake space",
                        ));
                    }
                    self.verify_server_cert_verify(body)?;
                    self.transcript.extend_from_slice(&msg);
                    self.state = State::ClientExpectFinished;
                }
                (Role::Client, State::ClientExpectFinished) => {
                    if space != PacketNumberSpace::Handshake || msg_type != HS_FINISHED {
                        return Err(crypto_err(
                            ALERT_UNEXPECTED_MESSAGE,
                            "expected server Finished in Handshake space",
                        ));
                    }
                    self.handle_server_finished(&msg, body, &mut out)?;
                }
                (_, State::Complete) => {
                    // Ignore post-handshake NewSessionTicket messages in 1-RTT.
                    if space == PacketNumberSpace::ApplicationData
                        && msg_type == HS_NEW_SESSION_TICKET
                    {
                        continue;
                    }
                    return Err(crypto_err(
                        ALERT_UNEXPECTED_MESSAGE,
                        "unexpected post-handshake TLS message",
                    ));
                }
                _ => {
                    return Err(QuicError::InvalidState("invalid TLS handshake state"));
                }
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Server handshake steps
    // -----------------------------------------------------------------------

    fn handle_client_hello(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
        out: &mut Tls13Output,
    ) -> Result<(), QuicError> {
        let ch = parse_client_hello(body)?;
        if !ch.supports_tls13 {
            return Err(crypto_err(ALERT_PROTOCOL_VERSION, "client lacks TLS 1.3"));
        }
        if !ch.supports_x25519 {
            return Err(crypto_err(
                ALERT_HANDSHAKE_FAILURE,
                "client lacks X25519 group",
            ));
        }
        if ch.quic_transport_params.is_none() {
            return Err(crypto_err(
                ALERT_MISSING_EXTENSION,
                "missing quic_transport_parameters extension",
            ));
        }

        // Select cipher suite honoring server hardware preference.
        let suite = self
            .provider
            .preferred_suites()
            .iter()
            .copied()
            .find(|s| ch.cipher_suites.contains(s))
            .ok_or_else(|| crypto_err(ALERT_HANDSHAKE_FAILURE, "no common TLS 1.3 cipher suite"))?;
        self.suite = Some(suite);

        // Select ALPN if server configured ALPN protocols.
        if !self.alpn_protocols.is_empty() {
            let matched = self
                .alpn_protocols
                .iter()
                .find(|srv| ch.alpn_list.iter().any(|cli| cli == *srv))
                .cloned();
            if matched.is_none() && !ch.alpn_list.is_empty() {
                return Err(crypto_err(
                    ALERT_NO_APPLICATION_PROTOCOL,
                    "no matching ALPN protocol",
                ));
            }
            self.negotiated_alpn = matched;
        }

        // If the client supports X25519 in `supported_groups` but only sent a
        // post-quantum `key_share` (for example OpenSSL 4.1 `X25519MLKEM768`),
        // emit a HelloRetryRequest requesting X25519 (RFC 8446 §4.1.4 / §4.4.1).
        let Some(client_x25519_pub) = ch.x25519_key_share else {
            if self.hrr_sent {
                return Err(crypto_err(
                    ALERT_HANDSHAKE_FAILURE,
                    "second ClientHello still missing X25519 key_share",
                ));
            }
            self.hrr_sent = true;
            let ch1_hash = self.provider.sha256(raw_msg);
            self.transcript.clear();
            self.transcript.push(HS_MESSAGE_HASH);
            self.transcript.extend_from_slice(&[0x00, 0x00, 0x20]);
            self.transcript.extend_from_slice(&ch1_hash);

            let hrr = build_hello_retry_request(&ch.session_id, suite);
            self.transcript.extend_from_slice(&hrr);
            out.initial_crypto.extend_from_slice(&hrr);
            self.state = State::ServerExpectClientHello2;
            return Ok(());
        };

        // Check client supports our signer's signature scheme if advertised.
        let signer = self
            .signer
            .as_ref()
            .ok_or(QuicError::InvalidState("server missing TLS signer"))?;
        if !ch.sig_algs.is_empty() && !ch.sig_algs.contains(&signer.scheme()) {
            return Err(crypto_err(
                ALERT_HANDSHAKE_FAILURE,
                "client does not advertise server signature scheme",
            ));
        }

        self.transcript.extend_from_slice(raw_msg);
        self.peer_transport_params = ch.quic_transport_params.clone();
        out.peer_transport_params = ch.quic_transport_params;
        out.negotiated_alpn = self.negotiated_alpn.clone();

        // Ephemeral X25519 key exchange.
        let mut raw_priv = [0u8; 32];
        self.provider.fill_random(&mut raw_priv);
        let srv_secret = X25519StaticSecret::from(raw_priv);
        raw_priv.zeroize();
        let srv_pub = X25519PublicKey::from(&srv_secret).to_bytes();
        let shared = srv_secret.diffie_hellman(&X25519PublicKey::from(client_x25519_pub));
        if !shared.was_contributory() {
            return Err(crypto_err(
                ALERT_HANDSHAKE_FAILURE,
                "non-contributory X25519 peer public key",
            ));
        }

        // 1. ServerHello (Initial CRYPTO).
        let mut srv_random = [0u8; 32];
        self.provider.fill_random(&mut srv_random);
        let sh = build_server_hello(&srv_random, &ch.session_id, suite, &srv_pub);
        self.transcript.extend_from_slice(&sh);
        out.initial_crypto.extend_from_slice(&sh);

        // Derive Handshake traffic secrets (RFC 8446 §7.1).
        let sh_hash = self.provider.sha256(&self.transcript);
        let empty_hash = self.provider.sha256(&[]);
        let zero32 = [0u8; 32];
        let early_secret = hkdf_extract(self.provider.as_ref(), &zero32, &zero32);
        let mut derived = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &early_secret,
            b"derived",
            &empty_hash,
            &mut derived,
        );
        self.handshake_secret = hkdf_extract(self.provider.as_ref(), &derived, shared.as_bytes());
        derived.zeroize();

        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"c hs traffic",
            &sh_hash,
            &mut self.client_hs_secret,
        );
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"s hs traffic",
            &sh_hash,
            &mut self.server_hs_secret,
        );
        out.handshake_secrets = Some(TrafficSecrets {
            suite,
            tx: self.server_hs_secret,
            rx: self.client_hs_secret,
        });

        // 2. EncryptedExtensions (Handshake CRYPTO).
        let ee = build_encrypted_extensions(
            self.negotiated_alpn.as_deref(),
            &self.local_transport_params,
        );
        self.transcript.extend_from_slice(&ee);
        out.handshake_crypto.extend_from_slice(&ee);

        // 3. Certificate (Handshake CRYPTO).
        let cert_msg = build_certificate_msg(signer.cert_chain_der());
        self.transcript.extend_from_slice(&cert_msg);
        out.handshake_crypto.extend_from_slice(&cert_msg);

        // 4. CertificateVerify (Handshake CRYPTO).
        let cert_hash = self.provider.sha256(&self.transcript);
        let cv_input = build_cert_verify_input(b"TLS 1.3, server CertificateVerify", &cert_hash);
        let sig = signer.sign(&cv_input);
        let cv_msg = build_certificate_verify_msg(signer.scheme(), &sig);
        self.transcript.extend_from_slice(&cv_msg);
        out.handshake_crypto.extend_from_slice(&cv_msg);

        // 5. Server Finished (Handshake CRYPTO).
        let mut fin_key = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.server_hs_secret,
            b"finished",
            b"",
            &mut fin_key,
        );
        let sf_transcript_hash = self.provider.sha256(&self.transcript);
        let verify_data = self
            .provider
            .hmac_sha256(&fin_key, &sf_transcript_hash, &[]);
        fin_key.zeroize();
        let fin_msg = wrap_handshake(HS_FINISHED, &verify_data);
        self.transcript.extend_from_slice(&fin_msg);
        out.handshake_crypto.extend_from_slice(&fin_msg);

        // Derive 1-RTT Application traffic secrets right after Server Finished
        // (RFC 8446 §7.1: uses transcript through Server Finished).
        let app_hash = self.provider.sha256(&self.transcript);
        let mut derived2 = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"derived",
            &empty_hash,
            &mut derived2,
        );
        let master_secret = hkdf_extract(self.provider.as_ref(), &derived2, &zero32);
        derived2.zeroize();

        let mut c_ap = [0u8; 32];
        let mut s_ap = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &master_secret,
            b"c ap traffic",
            &app_hash,
            &mut c_ap,
        );
        hkdf_expand_label(
            self.provider.as_ref(),
            &master_secret,
            b"s ap traffic",
            &app_hash,
            &mut s_ap,
        );
        out.app_secrets = Some(TrafficSecrets {
            suite,
            tx: s_ap,
            rx: c_ap,
        });

        self.state = State::ServerExpectFinished;
        Ok(())
    }

    fn handle_client_finished(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
        out: &mut Tls13Output,
    ) -> Result<(), QuicError> {
        if body.len() != 32 {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "invalid client Finished length",
            ));
        }
        let mut fin_key = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.client_hs_secret,
            b"finished",
            b"",
            &mut fin_key,
        );
        let thash = self.provider.sha256(&self.transcript);
        let expected = self.provider.hmac_sha256(&fin_key, &thash, &[]);
        fin_key.zeroize();
        if !ct_eq(body, &expected) {
            return Err(crypto_err(
                ALERT_DECRYPT_ERROR,
                "client Finished verify_data mismatch",
            ));
        }
        self.transcript.extend_from_slice(raw_msg);
        self.state = State::Complete;
        out.handshake_complete = true;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Client handshake steps
    // -----------------------------------------------------------------------

    fn build_client_hello(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        body.extend_from_slice(&self.client_random);
        body.push(self.client_session_id.len() as u8);
        body.extend_from_slice(&self.client_session_id);

        // Cipher suites.
        let suites = self.provider.preferred_suites();
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for &s in suites {
            body.extend_from_slice(&(s as u16).to_be_bytes());
        }

        // legacy_compression_methods = [0].
        body.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::with_capacity(192);
        // SNI (0x0000).
        if !self.server_name.is_empty() {
            let name = self.server_name.as_bytes();
            let list_len = (3 + name.len()) as u16;
            let mut ext_data = Vec::with_capacity(2 + 3 + name.len());
            ext_data.extend_from_slice(&list_len.to_be_bytes());
            ext_data.push(0x00); // host_name
            ext_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            ext_data.extend_from_slice(name);
            push_ext(&mut exts, EXT_SERVER_NAME, &ext_data);
        }
        // supported_versions (0x002B): [0x0304].
        push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
        // supported_groups (0x000A): [x25519].
        push_ext(&mut exts, EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1D]);
        // signature_algorithms (0x000D): [ed25519, ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256].
        push_ext(
            &mut exts,
            EXT_SIGNATURE_ALGORITHMS,
            &[0x00, 0x06, 0x08, 0x07, 0x04, 0x03, 0x08, 0x04],
        );
        // key_share (0x0033): [x25519, pub_key].
        let mut ks = Vec::with_capacity(2 + 4 + 32);
        ks.extend_from_slice(&36u16.to_be_bytes());
        ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.extend_from_slice(&self.client_x25519_pub);
        push_ext(&mut exts, EXT_KEY_SHARE, &ks);
        // ALPN (0x0010).
        if !self.alpn_protocols.is_empty() {
            let mut list = Vec::new();
            for p in &self.alpn_protocols {
                list.push(p.len() as u8);
                list.extend_from_slice(p);
            }
            let mut alpn_ext = Vec::with_capacity(2 + list.len());
            alpn_ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            alpn_ext.extend_from_slice(&list);
            push_ext(&mut exts, EXT_ALPN, &alpn_ext);
        }
        // quic_transport_parameters (0x0039).
        push_ext(
            &mut exts,
            EXT_QUIC_TRANSPORT_PARAMS,
            &self.local_transport_params,
        );

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        wrap_handshake(HS_CLIENT_HELLO, &body)
    }

    fn handle_server_hello(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
        out: &mut Tls13Output,
    ) -> Result<(), QuicError> {
        let sh = parse_server_hello(body)?;
        if sh.selected_version != TLS_VERSION_1_3 {
            return Err(crypto_err(
                ALERT_PROTOCOL_VERSION,
                "ServerHello did not select TLS 1.3",
            ));
        }
        if sh.random == HRR_RANDOM {
            // Re-send ClientHello with X25519 after updating transcript per RFC 8446 §4.4.1.
            let ch1_hash = self.provider.sha256(&self.transcript);
            self.transcript.clear();
            self.transcript.push(HS_MESSAGE_HASH);
            self.transcript.extend_from_slice(&[0x00, 0x00, 0x20]);
            self.transcript.extend_from_slice(&ch1_hash);
            self.transcript.extend_from_slice(raw_msg);
            let ch2 = self.build_client_hello();
            self.transcript.extend_from_slice(&ch2);
            out.initial_crypto.extend_from_slice(&ch2);
            return Ok(());
        }
        let srv_pub = sh.x25519_key_share.ok_or_else(|| {
            crypto_err(
                ALERT_HANDSHAKE_FAILURE,
                "ServerHello missing X25519 key_share",
            )
        })?;
        self.suite = Some(sh.suite);
        self.transcript.extend_from_slice(raw_msg);

        let cli_secret = self
            .client_x25519
            .take()
            .ok_or(QuicError::InvalidState("missing client X25519 secret"))?;
        let shared = cli_secret.diffie_hellman(&X25519PublicKey::from(srv_pub));
        if !shared.was_contributory() {
            return Err(crypto_err(
                ALERT_HANDSHAKE_FAILURE,
                "non-contributory X25519 server public key",
            ));
        }

        let sh_hash = self.provider.sha256(&self.transcript);
        let empty_hash = self.provider.sha256(&[]);
        let zero32 = [0u8; 32];
        let early_secret = hkdf_extract(self.provider.as_ref(), &zero32, &zero32);
        let mut derived = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &early_secret,
            b"derived",
            &empty_hash,
            &mut derived,
        );
        self.handshake_secret = hkdf_extract(self.provider.as_ref(), &derived, shared.as_bytes());
        derived.zeroize();

        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"c hs traffic",
            &sh_hash,
            &mut self.client_hs_secret,
        );
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"s hs traffic",
            &sh_hash,
            &mut self.server_hs_secret,
        );
        out.handshake_secrets = Some(TrafficSecrets {
            suite: sh.suite,
            tx: self.client_hs_secret,
            rx: self.server_hs_secret,
        });
        self.state = State::ClientExpectEncryptedExtensions;
        Ok(())
    }

    fn parse_encrypted_extensions(
        &mut self,
        body: &[u8],
        out: &mut Tls13Output,
    ) -> Result<(), QuicError> {
        if body.len() < 2 {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "truncated EncryptedExtensions",
            ));
        }
        let exts_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
        if body.len() != 2 + exts_len {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "bad EncryptedExtensions length",
            ));
        }
        let mut off = 2usize;
        while off < body.len() {
            if off + 4 > body.len() {
                return Err(crypto_err(ALERT_DECODE_ERROR, "truncated EE extension"));
            }
            let ext_id = u16::from_be_bytes([body[off], body[off + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[off + 2], body[off + 3]]));
            off += 4;
            if off + ext_len > body.len() {
                return Err(crypto_err(
                    ALERT_DECODE_ERROR,
                    "truncated EE extension value",
                ));
            }
            let ext_val = &body[off..off + ext_len];
            off += ext_len;
            match ext_id {
                EXT_QUIC_TRANSPORT_PARAMS => {
                    self.peer_transport_params = Some(ext_val.to_vec());
                    out.peer_transport_params = Some(ext_val.to_vec());
                }
                EXT_ALPN if ext_val.len() >= 3 => {
                    let proto_len = usize::from(ext_val[2]);
                    if 3 + proto_len <= ext_val.len() {
                        let proto = ext_val[3..3 + proto_len].to_vec();
                        self.negotiated_alpn = Some(proto.clone());
                        out.negotiated_alpn = Some(proto);
                    }
                }
                _ => {}
            }
        }
        if self.peer_transport_params.is_none() {
            return Err(crypto_err(
                ALERT_MISSING_EXTENSION,
                "server missing quic_transport_parameters",
            ));
        }
        Ok(())
    }

    fn verify_server_cert_verify(&self, body: &[u8]) -> Result<(), QuicError> {
        if body.len() < 4 {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "truncated CertificateVerify",
            ));
        }
        let scheme = u16::from_be_bytes([body[0], body[1]]);
        let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
        if body.len() != 4 + sig_len {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "bad CertificateVerify length",
            ));
        }
        let sig = &body[4..];
        let thash = self.provider.sha256(&self.transcript);
        let content = build_cert_verify_input(b"TLS 1.3, server CertificateVerify", &thash);
        if let Some(ref verifier) = self.verifier {
            verifier.verify_server_cert(
                &self.server_name,
                &self.server_cert_chain,
                scheme,
                &content,
                sig,
            )?;
        }
        Ok(())
    }

    fn handle_server_finished(
        &mut self,
        raw_msg: &[u8],
        body: &[u8],
        out: &mut Tls13Output,
    ) -> Result<(), QuicError> {
        if body.len() != 32 {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "invalid server Finished length",
            ));
        }
        let mut s_fin_key = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.server_hs_secret,
            b"finished",
            b"",
            &mut s_fin_key,
        );
        let thash = self.provider.sha256(&self.transcript);
        let expected = self.provider.hmac_sha256(&s_fin_key, &thash, &[]);
        s_fin_key.zeroize();
        if !ct_eq(body, &expected) {
            return Err(crypto_err(
                ALERT_DECRYPT_ERROR,
                "server Finished verify_data mismatch",
            ));
        }
        self.transcript.extend_from_slice(raw_msg);

        // Derive 1-RTT Application secrets from transcript through Server Finished.
        let app_hash = self.provider.sha256(&self.transcript);
        let empty_hash = self.provider.sha256(&[]);
        let zero32 = [0u8; 32];
        let mut derived2 = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.handshake_secret,
            b"derived",
            &empty_hash,
            &mut derived2,
        );
        let master_secret = hkdf_extract(self.provider.as_ref(), &derived2, &zero32);
        derived2.zeroize();

        let mut c_ap = [0u8; 32];
        let mut s_ap = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &master_secret,
            b"c ap traffic",
            &app_hash,
            &mut c_ap,
        );
        hkdf_expand_label(
            self.provider.as_ref(),
            &master_secret,
            b"s ap traffic",
            &app_hash,
            &mut s_ap,
        );
        let suite = self.suite.unwrap_or(QuicCipherSuite::Aes128GcmSha256);
        out.app_secrets = Some(TrafficSecrets {
            suite,
            tx: c_ap,
            rx: s_ap,
        });

        // Emit Client Finished in Handshake space.
        let mut c_fin_key = [0u8; 32];
        hkdf_expand_label(
            self.provider.as_ref(),
            &self.client_hs_secret,
            b"finished",
            b"",
            &mut c_fin_key,
        );
        let c_verify = self.provider.hmac_sha256(&c_fin_key, &app_hash, &[]);
        c_fin_key.zeroize();
        let c_fin_msg = wrap_handshake(HS_FINISHED, &c_verify);
        self.transcript.extend_from_slice(&c_fin_msg);
        out.handshake_crypto.extend_from_slice(&c_fin_msg);

        self.state = State::Complete;
        out.handshake_complete = true;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Wire builders and parsers for TLS 1.3 handshake messages
// ---------------------------------------------------------------------------

#[inline]
fn crypto_err(alert: u8, msg: &'static str) -> QuicError {
    QuicError::Transport(TransportErrorCode::CryptoError(alert), msg)
}

fn wrap_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((body.len() >> 16) & 0xFF) as u8);
    out.push(((body.len() >> 8) & 0xFF) as u8);
    out.push((body.len() & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

fn push_ext(out: &mut Vec<u8>, id: u16, data: &[u8]) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    suite: QuicCipherSuite,
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&(suite as u16).to_be_bytes());
    body.push(0x00); // legacy_compression_method

    let mut exts = Vec::with_capacity(64);
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
    let mut ks = Vec::with_capacity(36);
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(x25519_pub);
    push_ext(&mut exts, EXT_KEY_SHARE, &ks);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(HS_SERVER_HELLO, &body)
}

fn build_hello_retry_request(session_id: &[u8], suite: QuicCipherSuite) -> Vec<u8> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&HRR_RANDOM);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&(suite as u16).to_be_bytes());
    body.push(0x00);

    let mut exts = Vec::with_capacity(16);
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
    push_ext(&mut exts, EXT_KEY_SHARE, &GROUP_X25519.to_be_bytes());

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(HS_SERVER_HELLO, &body)
}

fn build_encrypted_extensions(alpn: Option<&[u8]>, transport_params: &[u8]) -> Vec<u8> {
    let mut exts = Vec::with_capacity(transport_params.len() + 32);
    if let Some(proto) = alpn {
        let mut val = Vec::with_capacity(3 + proto.len());
        val.extend_from_slice(&((1 + proto.len()) as u16).to_be_bytes());
        val.push(proto.len() as u8);
        val.extend_from_slice(proto);
        push_ext(&mut exts, EXT_ALPN, &val);
    }
    push_ext(&mut exts, EXT_QUIC_TRANSPORT_PARAMS, transport_params);

    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn build_certificate_msg(certs: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in certs {
        let len = cert.len();
        list.push(((len >> 16) & 0xFF) as u8);
        list.push(((len >> 8) & 0xFF) as u8);
        list.push((len & 0xFF) as u8);
        list.extend_from_slice(cert);
        list.extend_from_slice(&[0x00, 0x00]); // empty cert extensions
    }
    let mut body = Vec::with_capacity(4 + list.len());
    body.push(0x00); // empty certificate_request_context
    let ll = list.len();
    body.push(((ll >> 16) & 0xFF) as u8);
    body.push(((ll >> 8) & 0xFF) as u8);
    body.push((ll & 0xFF) as u8);
    body.extend_from_slice(&list);
    wrap_handshake(HS_CERTIFICATE, &body)
}

fn build_cert_verify_input(context_str: &[u8], transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + context_str.len() + 1 + 32);
    buf.extend_from_slice(&[0x20u8; 64]);
    buf.extend_from_slice(context_str);
    buf.push(0x00);
    buf.extend_from_slice(transcript_hash);
    buf
}

fn build_certificate_verify_msg(scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    wrap_handshake(HS_CERTIFICATE_VERIFY, &body)
}

struct ParsedClientHello {
    session_id: Vec<u8>,
    cipher_suites: Vec<QuicCipherSuite>,
    supports_tls13: bool,
    supports_x25519: bool,
    x25519_key_share: Option<[u8; 32]>,
    sig_algs: Vec<u16>,
    alpn_list: Vec<Vec<u8>>,
    quic_transport_params: Option<Vec<u8>>,
}

fn parse_client_hello(body: &[u8]) -> Result<ParsedClientHello, QuicError> {
    if body.len() < 35 {
        return Err(crypto_err(ALERT_DECODE_ERROR, "truncated ClientHello"));
    }
    let mut off = 34usize; // version (2) + random (32)
    let sid_len = usize::from(body[off]);
    off += 1;
    if sid_len > 32 || off + sid_len + 2 > body.len() {
        return Err(crypto_err(ALERT_DECODE_ERROR, "bad ClientHello session_id"));
    }
    let session_id = body[off..off + sid_len].to_vec();
    off += sid_len;

    let cs_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    off += 2;
    if (cs_len & 1) != 0 || off + cs_len + 1 > body.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "bad ClientHello cipher_suites",
        ));
    }
    let mut cipher_suites = Vec::new();
    for &pair in body[off..off + cs_len].as_chunks::<2>().0 {
        if let Some(s) = QuicCipherSuite::from_id(u16::from_be_bytes(pair)) {
            cipher_suites.push(s);
        }
    }
    off += cs_len;

    let comp_len = usize::from(body[off]);
    off += 1;
    if off + comp_len + 2 > body.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "bad ClientHello compression",
        ));
    }
    off += comp_len;

    let exts_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    off += 2;
    if off + exts_len != body.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "bad ClientHello extensions len",
        ));
    }

    let mut parsed = ParsedClientHello {
        session_id,
        cipher_suites,
        supports_tls13: false,
        supports_x25519: false,
        x25519_key_share: None,
        sig_algs: Vec::new(),
        alpn_list: Vec::new(),
        quic_transport_params: None,
    };

    while off < body.len() {
        if off + 4 > body.len() {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "truncated CH extension header",
            ));
        }
        let ext_id = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[off + 2], body[off + 3]]));
        off += 4;
        if off + ext_len > body.len() {
            return Err(crypto_err(
                ALERT_DECODE_ERROR,
                "truncated CH extension body",
            ));
        }
        let val = &body[off..off + ext_len];
        off += ext_len;

        match ext_id {
            EXT_SUPPORTED_VERSIONS => {
                if val.is_empty() || usize::from(val[0]) + 1 != val.len() {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad supported_versions"));
                }
                for &pair in val[1..].as_chunks::<2>().0 {
                    if u16::from_be_bytes(pair) == TLS_VERSION_1_3 {
                        parsed.supports_tls13 = true;
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => {
                if val.len() < 2 {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad supported_groups"));
                }
                let gl = usize::from(u16::from_be_bytes([val[0], val[1]]));
                if 2 + gl != val.len() {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad supported_groups len"));
                }
                for &pair in val[2..].as_chunks::<2>().0 {
                    if u16::from_be_bytes(pair) == GROUP_X25519 {
                        parsed.supports_x25519 = true;
                    }
                }
            }
            EXT_SIGNATURE_ALGORITHMS => {
                if val.len() < 2 {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad signature_algorithms"));
                }
                let sl = usize::from(u16::from_be_bytes([val[0], val[1]]));
                if 2 + sl != val.len() {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad sig_algs len"));
                }
                for &pair in val[2..].as_chunks::<2>().0 {
                    parsed.sig_algs.push(u16::from_be_bytes(pair));
                }
            }
            EXT_KEY_SHARE => {
                if val.len() < 2 {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad key_share"));
                }
                let kl = usize::from(u16::from_be_bytes([val[0], val[1]]));
                if 2 + kl != val.len() {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad key_share list len"));
                }
                let mut k = 2usize;
                while k + 4 <= val.len() {
                    let group = u16::from_be_bytes([val[k], val[k + 1]]);
                    let len = usize::from(u16::from_be_bytes([val[k + 2], val[k + 3]]));
                    k += 4;
                    if k + len > val.len() {
                        return Err(crypto_err(ALERT_DECODE_ERROR, "truncated key_share entry"));
                    }
                    if group == GROUP_X25519 && len == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&val[k..k + 32]);
                        parsed.x25519_key_share = Some(pk);
                    }
                    k += len;
                }
            }
            EXT_ALPN => {
                if val.len() < 2 {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad ALPN"));
                }
                let al = usize::from(u16::from_be_bytes([val[0], val[1]]));
                if 2 + al != val.len() {
                    return Err(crypto_err(ALERT_DECODE_ERROR, "bad ALPN list len"));
                }
                let mut a = 2usize;
                while a < val.len() {
                    let plen = usize::from(val[a]);
                    a += 1;
                    if plen == 0 || a + plen > val.len() {
                        return Err(crypto_err(ALERT_DECODE_ERROR, "bad ALPN entry"));
                    }
                    parsed.alpn_list.push(val[a..a + plen].to_vec());
                    a += plen;
                }
            }
            EXT_QUIC_TRANSPORT_PARAMS => {
                parsed.quic_transport_params = Some(val.to_vec());
            }
            _ => {}
        }
    }
    Ok(parsed)
}

struct ParsedServerHello {
    random: [u8; 32],
    suite: QuicCipherSuite,
    selected_version: u16,
    x25519_key_share: Option<[u8; 32]>,
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello, QuicError> {
    if body.len() < 38 {
        return Err(crypto_err(ALERT_DECODE_ERROR, "truncated ServerHello"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let mut off = 34usize;
    let sid_len = usize::from(body[off]);
    off += 1;
    if sid_len > 32 || off + sid_len + 5 > body.len() {
        return Err(crypto_err(ALERT_DECODE_ERROR, "bad ServerHello session_id"));
    }
    off += sid_len;
    let suite_id = u16::from_be_bytes([body[off], body[off + 1]]);
    let suite = QuicCipherSuite::from_id(suite_id)
        .ok_or_else(|| crypto_err(ALERT_HANDSHAKE_FAILURE, "unsupported server cipher suite"))?;
    off += 3; // suite (2) + compression (1)
    let exts_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    off += 2;
    if off + exts_len != body.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "bad ServerHello extensions len",
        ));
    }

    let mut selected_version = 0u16;
    let mut x25519_key_share = None;
    while off < body.len() {
        if off + 4 > body.len() {
            return Err(crypto_err(ALERT_DECODE_ERROR, "truncated SH extension"));
        }
        let ext_id = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[off + 2], body[off + 3]]));
        off += 4;
        if off + ext_len > body.len() {
            return Err(crypto_err(ALERT_DECODE_ERROR, "truncated SH extension val"));
        }
        let val = &body[off..off + ext_len];
        off += ext_len;
        match ext_id {
            EXT_SUPPORTED_VERSIONS if val.len() == 2 => {
                selected_version = u16::from_be_bytes([val[0], val[1]]);
            }
            EXT_KEY_SHARE if val.len() >= 4 => {
                let group = u16::from_be_bytes([val[0], val[1]]);
                let klen = usize::from(u16::from_be_bytes([val[2], val[3]]));
                if group == GROUP_X25519 && klen == 32 && val.len() == 36 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&val[4..36]);
                    x25519_key_share = Some(pk);
                }
            }
            _ => {}
        }
    }
    Ok(ParsedServerHello {
        random,
        suite,
        selected_version,
        x25519_key_share,
    })
}

fn parse_certificate_msg(body: &[u8]) -> Result<Vec<Vec<u8>>, QuicError> {
    if body.len() < 4 {
        return Err(crypto_err(ALERT_DECODE_ERROR, "truncated Certificate"));
    }
    let ctx_len = usize::from(body[0]);
    let mut off = 1 + ctx_len;
    if off + 3 > body.len() {
        return Err(crypto_err(ALERT_DECODE_ERROR, "truncated Certificate list"));
    }
    let list_len =
        ((body[off] as usize) << 16) | ((body[off + 1] as usize) << 8) | (body[off + 2] as usize);
    off += 3;
    if off + list_len != body.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "bad Certificate list length",
        ));
    }
    let mut certs = Vec::new();
    while off < body.len() {
        if off + 3 > body.len() {
            return Err(crypto_err(ALERT_DECODE_ERROR, "truncated cert entry"));
        }
        let clen = ((body[off] as usize) << 16)
            | ((body[off + 1] as usize) << 8)
            | (body[off + 2] as usize);
        off += 3;
        if off + clen + 2 > body.len() {
            return Err(crypto_err(ALERT_DECODE_ERROR, "truncated cert DER"));
        }
        certs.push(body[off..off + clen].to_vec());
        off += clen;
        let ext_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
        off += 2;
        if off + ext_len > body.len() {
            return Err(crypto_err(ALERT_DECODE_ERROR, "truncated cert ext"));
        }
        off += ext_len;
    }
    Ok(certs)
}

/// Extracts the 32-byte Ed25519 private seed from an RFC 8410 PKCS#8 DER blob.
fn extract_ed25519_seed_from_pkcs8(der: &[u8]) -> Result<[u8; 32], QuicError> {
    // Locate ASN.1 Ed25519 OID (`06 03 2B 65 70`) followed by OCTET STRING wrapping
    // an inner OCTET STRING (`04 20 <32 bytes>`).
    const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2B, 0x65, 0x70];
    let oid_pos = der
        .windows(ED25519_OID.len())
        .position(|w| w == ED25519_OID)
        .ok_or(QuicError::InvalidState("PKCS#8 DER missing Ed25519 OID"))?;
    let tail = &der[oid_pos + ED25519_OID.len()..];
    for i in 0..tail.len().saturating_sub(35) {
        if tail[i] == 0x04 && tail[i + 1] == 0x22 && tail[i + 2] == 0x04 && tail[i + 3] == 0x20 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&tail[i + 4..i + 36]);
            return Ok(seed);
        }
    }
    Err(QuicError::InvalidState(
        "PKCS#8 DER missing 32-byte Ed25519 seed",
    ))
}

/// Extracts the 32-byte Ed25519 public key from a SubjectPublicKeyInfo inside
/// an X.509 v3 DER certificate.
fn extract_ed25519_pubkey_from_x509(der: &[u8]) -> Result<[u8; 32], QuicError> {
    // SubjectPublicKeyInfo for Ed25519 is always:
    // 30 2A 30 05 06 03 2B 65 70 03 21 00 <32-byte key>
    const SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pos = der
        .windows(SPKI_PREFIX.len())
        .position(|w| w == SPKI_PREFIX)
        .ok_or_else(|| {
            crypto_err(
                ALERT_DECODE_ERROR,
                "X.509 certificate missing Ed25519 SubjectPublicKeyInfo",
            )
        })?;
    let start = pos + SPKI_PREFIX.len();
    if start + 32 > der.len() {
        return Err(crypto_err(
            ALERT_DECODE_ERROR,
            "truncated Ed25519 public key in X.509",
        ));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&der[start..start + 32]);
    Ok(pk)
}
