// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Direct RFC 9000 QUIC transport for AutoYou Connect built directly on [`noq`].
//!
//! Unlike `autoyou-connect-iroh` (which layers Iroh's magic-socket, QAD, and
//! optional relay machinery over `noq`), this crate binds a raw [`noq::Endpoint`]
//! directly to a UDP socket with:
//!
//! * **RFC 7250 TLS 1.3 Raw Public Keys** (Ed25519 SubjectPublicKeyInfo) — no
//!   X.509 certificate chain overhead, mutual client+server key verification,
//!   and strict remote endpoint key pinning in the TLS 1.3 handshake itself;
//! * **RFC 5705 TLS session exporter** (`EXPORTER-AutoYou-session-v1` /
//!   `autoyou/admission/1`), byte-identical to `autoyou-connect-iroh` and
//!   `the server transport`;
//! * **One `AYIR` frame per unidirectional QUIC stream**, prioritized by lane
//!   (`16 - lane.priority()`), realtime deadlines enforced with
//!   [`MEDIA_EXPIRED_CODE`] stream resets, and end-to-end bounded inbound
//!   memory (`OwnedSemaphorePermit` held until [`Link::recv`] consumes the
//!   frame).
//!
//! Route syntax:
//! `quic://<endpoint_id>@<ip>:<port>[,<ip2>:<port2>...]`

use async_trait::async_trait;
use autoyou_connect_core::{Delivery, Link, LinkAcceptor, LinkConnector, LinkError, LinkInfo, SharedLink};
use autoyou_connect_wire::{
    EXPORTER_CONTEXT, EXPORTER_LABEL, Frame, FrameHeader, HEADER_BYTES, Lane, MEDIA_EXPIRED_CODE, PAIR_ALPN, SESSION_ALPN,
    endpoint_bytes, endpoint_string,
};
use data_encoding::BASE32_DNSSEC;
use iroh_base::{PublicKey, SecretKey, Signature};
use noq::{
    ClientConfig, Connection, Endpoint, IdleTimeout, ReadError, ReadExactError, RecvStream, ServerConfig, TransportConfig,
    VarInt,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme, SupportedProtocolVersion,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    UnixTime, alg_id,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const MAX_INBOUND_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_READS: usize = 256;
const PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// Local UDP socket address to bind (`127.0.0.1:0` for loopback, `0.0.0.0:0` or `[::]:0` for LAN/WAN).
    pub bind: SocketAddr,
    /// Explicit addresses to advertise in `quic://` routes (e.g. Docker/WSL/NAT-forwarded ports).
    pub advertise: Vec<SocketAddr>,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self { bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), advertise: Vec::new() }
    }
}

impl QuicConfig {
    pub fn loopback() -> Self {
        Self { bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), advertise: Vec::new() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    #[error("invalid QUIC configuration: {0}")]
    Config(String),
    #[error("failed to bind QUIC UDP socket: {0}")]
    Bind(String),
}

fn build_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_uni_streams(VarInt::from_u32(MAX_CONCURRENT_READS as u32));
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(0));
    cfg.stream_receive_window(VarInt::from_u32(2 * 1024 * 1024));
    cfg.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    cfg.send_window(16 * 1024 * 1024);
    cfg.keep_alive_interval(Some(KEEP_ALIVE));
    if let Ok(idle) = IdleTimeout::try_from(IDLE_TIMEOUT) {
        cfg.max_idle_timeout(Some(idle));
    }
    Arc::new(cfg)
}

// ---------- RFC 7250 TLS 1.3 Raw Public Key (Ed25519) ----------

#[derive(Debug)]
struct Ed25519RawKeyAlg;

const ED25519_ALG: Ed25519RawKeyAlg = Ed25519RawKeyAlg;
const SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms =
    WebPkiSupportedAlgorithms { all: &[&ED25519_ALG], mapping: &[(SignatureScheme::ED25519, &[&ED25519_ALG])] };

impl SignatureVerificationAlgorithm for Ed25519RawKeyAlg {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let pk = PublicKey::try_from(public_key).map_err(|_| InvalidSignature)?;
        let sig = Signature::try_from(signature).map_err(|_| InvalidSignature)?;
        pk.verify(message, &sig).map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
    fn fips(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
struct Ed25519SigningKey {
    secret: SecretKey,
}

impl Ed25519SigningKey {
    fn spki(&self) -> SubjectPublicKeyInfoDer<'static> {
        rustls::sign::public_key_to_spki(&alg_id::ED25519, self.secret.public().as_bytes())
    }
}

impl rustls::sign::SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ED25519
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki())
    }
}

impl rustls::sign::Signer for Ed25519SigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.secret.sign(message).to_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[derive(Debug)]
struct RawKeyResolver {
    certified: Arc<rustls::sign::CertifiedKey>,
}

impl RawKeyResolver {
    fn new(seed: &[u8; 32]) -> Self {
        let signing = Arc::new(Ed25519SigningKey { secret: SecretKey::from_bytes(seed) });
        let spki = signing.spki();
        let cert = CertificateDer::from(spki.to_vec());
        Self { certified: Arc::new(rustls::sign::CertifiedKey::new(vec![cert], signing)) }
    }
}

impl rustls::client::ResolvesClientCert for RawKeyResolver {
    fn resolve(&self, _subjects: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.certified.clone())
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
    fn has_certs(&self) -> bool {
        true
    }
}

impl rustls::server::ResolvesServerCert for RawKeyResolver {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.certified.clone())
    }
    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

fn sni_for_endpoint(id: &[u8; 32]) -> String {
    format!("{}.quic.autoyou.invalid", BASE32_DNSSEC.encode(id))
}

fn endpoint_from_sni(name: &str) -> Option<[u8; 32]> {
    let mut parts = name.split('.');
    let b32 = parts.next()?;
    if parts.next()? != "quic" || parts.next()? != "autoyou" || parts.next()? != "invalid" || parts.next().is_some() {
        return None;
    }
    let decoded = BASE32_DNSSEC.decode(b32.as_bytes()).ok()?;
    decoded.try_into().ok()
}

/// Extract and strictly validate the 32-byte Ed25519 public key from a 44-byte SPKI DER slice.
fn extract_ed25519_from_spki(spki_bytes: &[u8]) -> Option<[u8; 32]> {
    if spki_bytes.len() != 44 {
        return None;
    }
    let raw: [u8; 32] = spki_bytes[12..44].try_into().ok()?;
    let expected = rustls::sign::public_key_to_spki(&alg_id::ED25519, raw);
    (expected.as_ref() == spki_bytes && PublicKey::from_bytes(&raw).is_ok()).then_some(raw)
}

#[derive(Debug)]
struct PinnedServerVerifier;

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        let ServerName::DnsName(dns) = server_name else {
            return Err(rustls::Error::UnsupportedNameType);
        };
        let expected_id =
            endpoint_from_sni(dns.as_ref()).ok_or(rustls::Error::InvalidCertificate(CertificateError::NotValidForName))?;
        let actual_id = extract_ed25519_from_spki(end_entity.as_ref())
            .ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if actual_id != expected_id {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(message, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &SUPPORTED_SIG_ALGS)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct MandatoryClientVerifier;

impl ClientCertVerifier for MandatoryClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        if extract_ed25519_from_spki(end_entity.as_ref()).is_none() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(message, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &SUPPORTED_SIG_ALGS)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn build_server_config(resolver: Arc<RawKeyResolver>, transport: Arc<TransportConfig>) -> Result<ServerConfig, QuicError> {
    let provider = autoyou_connect_tls::provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)
        .map_err(|e| QuicError::Config(e.to_string()))?
        .with_client_cert_verifier(Arc::new(MandatoryClientVerifier))
        .with_cert_resolver(resolver);
    tls.alpn_protocols = vec![PAIR_ALPN.to_vec(), SESSION_ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let quic_tls = QuicServerConfig::try_from(tls).map_err(|e| QuicError::Config(e.to_string()))?;
    let mut server = ServerConfig::with_crypto(Arc::new(quic_tls));
    server.transport_config(transport);
    Ok(server)
}

fn build_client_config(
    resolver: Arc<RawKeyResolver>,
    transport: Arc<TransportConfig>,
    alpn: &[u8],
) -> Result<ClientConfig, LinkError> {
    let provider = autoyou_connect_tls::provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)
        .map_err(|e| LinkError::Connect(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier))
        .with_client_cert_resolver(resolver);
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.enable_sni = false;
    tls.enable_early_data = false;
    let quic_tls = QuicClientConfig::try_from(tls).map_err(|e| LinkError::Connect(e.to_string()))?;
    let mut client = ClientConfig::new(Arc::new(quic_tls));
    client.transport_config(transport);
    Ok(client)
}

// ---------- Route Encoding & Parsing ----------

/// Format a direct `noq` QUIC route: `quic://<endpoint_id>@<addr1>,<addr2>`.
pub fn format_quic_route(endpoint_id: &str, addrs: &[SocketAddr]) -> String {
    let list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    format!("quic://{endpoint_id}@{}", list.join(","))
}

/// Parse a `quic://<endpoint_id>@<addr1>,<addr2>` route into `(remote_id_bytes, candidate_addrs)`.
pub fn parse_quic_route(route: &str) -> Result<([u8; 32], Vec<SocketAddr>), LinkError> {
    let trimmed = route.trim();
    let rest = trimmed.strip_prefix("quic://").ok_or_else(|| LinkError::Connect("not a quic:// route".into()))?;
    let (id_part, addr_part) =
        rest.split_once('@').ok_or_else(|| LinkError::Connect("quic:// route missing '<endpoint_id>@<addr>'".into()))?;
    let remote_id = endpoint_bytes(id_part).map_err(|_| LinkError::Connect("invalid endpoint id in quic:// route".into()))?;
    let mut addrs = Vec::new();
    for piece in addr_part.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let addr: SocketAddr = piece.parse().map_err(|_| LinkError::Connect(format!("invalid socket address {piece:?}")))?;
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return Err(LinkError::Connect("quic:// candidate address cannot use port 0 or unspecified IP".into()));
        }
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() || addrs.len() > 16 {
        return Err(LinkError::Connect("quic:// route must carry between 1 and 16 socket addresses".into()));
    }
    Ok((remote_id, addrs))
}

fn local_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for (bind, probe) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        if let Ok(socket) = std::net::UdpSocket::bind(bind)
            && socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
        {
            ips.push(local.ip());
        }
    }
    ips
}

// ---------- `NoqTransport`, `NoqAcceptor`, `NoqConnector`, `NoqLink` ----------

/// Dual-role (host + client) raw QUIC endpoint powered by [`noq`].
#[derive(Clone)]
pub struct NoqTransport {
    endpoint: Endpoint,
    local_id: [u8; 32],
    local_text: String,
    resolver: Arc<RawKeyResolver>,
    transport_cfg: Arc<TransportConfig>,
    advertise: Vec<SocketAddr>,
}

impl NoqTransport {
    pub fn bind(seed: &[u8; 32], config: QuicConfig) -> Result<Self, QuicError> {
        let secret = SecretKey::from_bytes(seed);
        let local_id = *secret.public().as_bytes();
        let local_text = endpoint_string(&local_id).map_err(|e| QuicError::Config(e.to_string()))?;
        let resolver = Arc::new(RawKeyResolver::new(seed));
        let transport_cfg = build_transport_config();
        let server_cfg = build_server_config(resolver.clone(), transport_cfg.clone())?;
        let endpoint = Endpoint::server(server_cfg, config.bind).map_err(|e| QuicError::Bind(e.to_string()))?;
        Ok(Self { endpoint, local_id, local_text, resolver, transport_cfg, advertise: config.advertise })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn local_id(&self) -> [u8; 32] {
        self.local_id
    }

    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        self.endpoint.local_addr().map_err(|e| QuicError::Bind(e.to_string()))
    }

    /// Candidate socket addresses reachable by peers.
    pub fn candidate_addrs(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        if let Ok(bound) = self.endpoint.local_addr() {
            if !bound.ip().is_unspecified() {
                out.push(bound);
            } else {
                for ip in local_ips() {
                    if ip.is_ipv4() == bound.is_ipv4() || bound.is_ipv6() {
                        let cand = SocketAddr::new(ip, bound.port());
                        if !out.contains(&cand) {
                            out.push(cand);
                        }
                    }
                }
            }
        }
        for extra in &self.advertise {
            if !extra.ip().is_unspecified() && extra.port() != 0 && !out.contains(extra) {
                out.push(*extra);
            }
        }
        out
    }

    /// `quic://<endpoint_id>@<ip:port>,...` route string, if at least one candidate address is known.
    pub fn route(&self) -> Option<String> {
        let addrs = self.candidate_addrs();
        (!addrs.is_empty()).then(|| format_quic_route(&self.local_text, &addrs))
    }

    pub fn acceptor(&self) -> NoqAcceptor {
        let (tx, rx) = mpsc::channel(64);
        let endpoint = self.endpoint.clone();
        let local_id = self.local_id;
        tokio::spawn(async move {
            let handshakes = Arc::new(tokio::sync::Semaphore::new(64));
            while let Some(incoming) = endpoint.accept().await {
                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let remote_addr = incoming.remote_address();
                    let connecting = match incoming.accept() {
                        Ok(c) => c,
                        Err(error) => {
                            tracing::debug!(%error, "rejected incoming noq packet");
                            return;
                        }
                    };
                    let connection = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                        Ok(Ok(conn)) => conn,
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "incoming noq QUIC handshake failed");
                            return;
                        }
                        Err(_) => return,
                    };
                    match NoqLink::new(connection, local_id, false, None, remote_addr) {
                        Ok(link) => {
                            let _ = tx.send(Arc::new(link) as SharedLink).await;
                        }
                        Err(error) => tracing::debug!(%error, "rejected incoming noq link"),
                    }
                });
            }
        });
        NoqAcceptor { rx: Mutex::new(rx) }
    }

    pub fn connector(&self) -> NoqConnector {
        NoqConnector {
            endpoint: self.endpoint.clone(),
            local_id: self.local_id,
            resolver: self.resolver.clone(),
            transport_cfg: self.transport_cfg.clone(),
        }
    }

    pub async fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        self.endpoint.wait_idle().await;
    }
}

pub struct NoqAcceptor {
    rx: Mutex<mpsc::Receiver<SharedLink>>,
}

#[async_trait]
impl LinkAcceptor for NoqAcceptor {
    async fn accept(&self) -> Option<SharedLink> {
        self.rx.lock().await.recv().await
    }
}

#[derive(Clone)]
pub struct NoqConnector {
    endpoint: Endpoint,
    local_id: [u8; 32],
    resolver: Arc<RawKeyResolver>,
    transport_cfg: Arc<TransportConfig>,
}

#[async_trait]
impl LinkConnector for NoqConnector {
    async fn connect(&self, route: &str, protocol: &[u8]) -> Result<SharedLink, LinkError> {
        if protocol != PAIR_ALPN && protocol != SESSION_ALPN {
            return Err(LinkError::Connect("unsupported protocol".into()));
        }
        let (expected_remote, addrs) = parse_quic_route(route)?;
        let client_cfg = build_client_config(self.resolver.clone(), self.transport_cfg.clone(), protocol)?;
        let sni = sni_for_endpoint(&expected_remote);
        let mut last_err = String::from("no reachable QUIC address");
        for addr in addrs {
            let connecting = match self.endpoint.connect_with(client_cfg.clone(), addr, &sni) {
                Ok(c) => c,
                Err(err) => {
                    last_err = err.to_string();
                    continue;
                }
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(conn)) => {
                    let link = NoqLink::new(conn, self.local_id, true, Some(expected_remote), addr)?;
                    return Ok(Arc::new(link));
                }
                Ok(Err(err)) => last_err = err.to_string(),
                Err(_) => last_err = format!("timed out reaching {addr}"),
            }
        }
        Err(LinkError::Connect(last_err))
    }
}

impl NoqConnector {
    /// Dial a raw [`noq::Connection`] with the same TLS 1.3 Ed25519 pinning (for low-level wire framing tests).
    pub async fn connect_raw(&self, route: &str, protocol: &[u8]) -> Result<Connection, LinkError> {
        let (expected_remote, addrs) = parse_quic_route(route)?;
        let client_cfg = build_client_config(self.resolver.clone(), self.transport_cfg.clone(), protocol)?;
        let sni = sni_for_endpoint(&expected_remote);
        let addr = *addrs.first().ok_or_else(|| LinkError::Connect("missing address".into()))?;
        let connecting = self.endpoint.connect_with(client_cfg, addr, &sni).map_err(|e| LinkError::Connect(e.to_string()))?;
        tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| LinkError::Connect("timed out".into()))?
            .map_err(|e| LinkError::Connect(e.to_string()))
    }
}

struct PermittedFrame {
    frame: Frame,
    _permit: OwnedSemaphorePermit,
}

/// One authenticated `noq` QUIC connection carrying AutoYou `AYIR` frames.
pub struct NoqLink {
    connection: Connection,
    info: LinkInfo,
    inbound: Mutex<mpsc::Receiver<PermittedFrame>>,
    closed: watch::Receiver<Option<String>>,
}

impl NoqLink {
    fn new(
        connection: Connection,
        local_id: [u8; 32],
        initiator: bool,
        expected_remote: Option<[u8; 32]>,
        remote_addr: SocketAddr,
    ) -> Result<Self, LinkError> {
        let handshake = connection.handshake_data().and_then(|any| any.downcast::<HandshakeData>().ok());
        let key_exchange =
            handshake.as_ref().and_then(|hd| hd.negotiated_key_exchange_group).map(autoyou_connect_tls::group_name);
        let protocol =
            handshake.and_then(|hd| hd.protocol).ok_or_else(|| LinkError::Connect("missing negotiated ALPN".into()))?;
        if protocol != PAIR_ALPN && protocol != SESSION_ALPN {
            connection.close(VarInt::from_u32(1), b"unsupported protocol");
            return Err(LinkError::Connect("unsupported protocol".into()));
        }
        let certs = connection
            .peer_identity()
            .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
            .ok_or_else(|| LinkError::Connect("missing peer Ed25519 raw public key".into()))?;
        let remote_id = certs
            .first()
            .and_then(|c| extract_ed25519_from_spki(c.as_ref()))
            .ok_or_else(|| LinkError::Connect("invalid peer Ed25519 SPKI".into()))?;
        if expected_remote.is_some_and(|exp| exp != remote_id) {
            connection.close(VarInt::from_u32(1), b"peer key mismatch");
            return Err(LinkError::Connect("peer Ed25519 key mismatch".into()));
        }
        let mut exporter = [0u8; 32];
        connection
            .export_keying_material(&mut exporter, EXPORTER_LABEL, EXPORTER_CONTEXT)
            .map_err(|_| LinkError::Connect("TLS keying material export failed".into()))?;
        let info = LinkInfo {
            transport: "noq",
            local_id,
            remote_id,
            protocol,
            exporter,
            initiator,
            path: format!("quic/noq/{remote_addr}"),
            key_exchange,
        };
        let (tx, rx) = mpsc::channel(512);
        let (closed_tx, closed_rx) = watch::channel(None);
        tokio::spawn(read_streams(connection.clone(), tx, closed_tx));
        Ok(Self { connection, info, inbound: Mutex::new(rx), closed: closed_rx })
    }
}

async fn read_streams(connection: Connection, tx: mpsc::Sender<PermittedFrame>, closed: watch::Sender<Option<String>>) {
    let budget = Arc::new(Semaphore::new(MAX_INBOUND_BYTES));
    let readers = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let reason = loop {
        tokio::select! {
            stream = connection.accept_uni() => {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => break error.to_string(),
                };
                let Ok(permit) = readers.clone().try_acquire_owned() else {
                    let _ = stream.stop(VarInt::from_u32(1));
                    connection.close(VarInt::from_u32(1), b"stream limit");
                    break "stream limit".to_string();
                };
                let (tx, budget, connection) = (tx.clone(), budget.clone(), connection.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(reason) = read_one(&mut stream, &tx, &budget).await {
                        connection.close(VarInt::from_u32(2), reason.as_bytes());
                    }
                });
            }
            error = connection.closed() => break error.to_string(),
        }
    };
    let _ = closed.send(Some(reason));
}

async fn read_one(stream: &mut RecvStream, tx: &mpsc::Sender<PermittedFrame>, budget: &Arc<Semaphore>) -> Result<(), String> {
    let mut header = [0u8; HEADER_BYTES];
    match tokio::time::timeout(HEADER_TIMEOUT, stream.read_exact(&mut header)).await {
        Ok(Ok(())) => {}
        Ok(Err(ReadExactError::ReadError(ReadError::Reset(code)))) if code == VarInt::from_u32(MEDIA_EXPIRED_CODE) => {
            return Ok(());
        }
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame header timeout".into()),
    }
    let header = FrameHeader::decode(&header).map_err(|e| e.to_string())?;
    let bytes_permit =
        budget.clone().try_acquire_many_owned(header.length.max(1) as u32).map_err(|_| "inbound backpressure".to_string())?;
    let mut payload = vec![0u8; header.length];
    match tokio::time::timeout(PAYLOAD_TIMEOUT, stream.read_exact(&mut payload)).await {
        Ok(Ok(())) => {}
        Ok(Err(ReadExactError::ReadError(ReadError::Reset(code)))) if code == VarInt::from_u32(MEDIA_EXPIRED_CODE) => {
            return Ok(());
        }
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame payload timeout".into()),
    }
    let mut trailing = [0u8; 1];
    match tokio::time::timeout(HEADER_TIMEOUT, stream.read(&mut trailing)).await {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(_))) => return Err("trailing bytes after frame".into()),
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame finish timeout".into()),
    }
    let frame = Frame {
        lane: header.lane,
        generation: header.generation,
        stream_id: header.stream_id,
        sequence: header.sequence,
        payload,
    };
    let permitted = PermittedFrame { frame, _permit: bytes_permit };
    if header.lane.realtime() {
        let _ = tx.try_send(permitted);
    } else if tx.send(permitted).await.is_err() {
        return Err("link dropped".into());
    }
    Ok(())
}

#[async_trait]
impl Link for NoqLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    async fn send(&self, frame: Frame, delivery: Delivery) -> Result<(), LinkError> {
        let header = frame.header().encode().map_err(|_| LinkError::Send)?;
        let priority = 16 - i32::from(frame.lane.priority());
        let lane = frame.lane;
        let write = async {
            let mut send = self.connection.open_uni().await.map_err(|e| LinkError::Closed(e.to_string()))?;
            let _ = send.set_priority(priority);
            let result = async {
                send.write_all(&header).await.map_err(|_| LinkError::Send)?;
                send.write_all(&frame.payload).await.map_err(|_| LinkError::Send)?;
                send.finish().map_err(|_| LinkError::Send)?;
                if lane == Lane::Enrollment {
                    tokio::time::timeout(Duration::from_secs(10), send.stopped())
                        .await
                        .map_err(|_| LinkError::Send)?
                        .map_err(|_| LinkError::Send)?;
                }
                Ok::<(), LinkError>(())
            }
            .await;
            if result.is_err() {
                let _ = send.reset(VarInt::from_u32(MEDIA_EXPIRED_CODE));
            }
            result
        };
        match delivery {
            Delivery::Reliable => write.await,
            Delivery::Realtime { max_age } => tokio::time::timeout(max_age, write).await.map_err(|_| LinkError::Expired)?,
        }
    }

    async fn recv(&self) -> Result<Frame, LinkError> {
        let mut inbound = self.inbound.lock().await;
        match inbound.recv().await {
            Some(PermittedFrame { frame, _permit }) => Ok(frame),
            None => Err(LinkError::Closed(self.closed.borrow().clone().unwrap_or_else(|| "connection closed".into()))),
        }
    }

    fn close(&self, code: u32, reason: &str) {
        self.connection.close(VarInt::from_u32(code), reason.as_bytes());
    }

    async fn closed(&self) -> String {
        self.connection.closed().await.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_and_sni_round_trip_and_reject_invalid_inputs() {
        let seed = [7u8; 32];
        let pubkey = *SecretKey::from_bytes(&seed).public().as_bytes();
        let sni = sni_for_endpoint(&pubkey);
        assert_eq!(endpoint_from_sni(&sni), Some(pubkey));
        assert_eq!(endpoint_from_sni("bad.example.com"), None);

        let id_str = endpoint_string(&pubkey).unwrap();
        let addr1: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let addr2: SocketAddr = "[::1]:4433".parse().unwrap();
        let route = format_quic_route(&id_str, &[addr1, addr2]);
        let (parsed_id, parsed_addrs) = parse_quic_route(&route).unwrap();
        assert_eq!(parsed_id, pubkey);
        assert_eq!(parsed_addrs, vec![addr1, addr2]);

        assert!(parse_quic_route("http://127.0.0.1:4433").is_err());
        assert!(parse_quic_route(&format!("quic://{id_str}@0.0.0.0:4433")).is_err());
        assert!(parse_quic_route(&format!("quic://{id_str}@127.0.0.1:0")).is_err());
    }
}
