// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `str0m` crypto provider backed by `dimpl` (DTLS 1.3 & DTLS 1.2)
//! and `rcgen` (`ring`) with zero C/OpenSSL/AWS-LC dependencies and
//! `#![forbid(unsafe_code)]`.
//!
//! Tracks the negotiated DTLS protocol version and key exchange group per peer
//! certificate fingerprint so callers and tests can verify that DTLS 1.3
//! (RFC 9147) with the post-quantum hybrid X25519MLKEM768 was negotiated.

use aes_09::cipher::Array;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2_11::Sha256;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, ProtocolVersion};
use str0m_proto::crypto::{
    AeadAes128Gcm, AeadAes128GcmCipher, AeadAes256Gcm, AeadAes256GcmCipher, Aes128CmSha1_80Cipher, CryptoError, CryptoProvider,
    DtlsVersion, Sha1HmacProvider, Sha1Provider, Sha256Provider, SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm,
    SupportedAes128CmSha1_80,
};

type Aes128Ctr = ctr::Ctr128BE<aes_09::Aes128>;
type HmacSha1 = Hmac<Sha1>;

/// DTLS policy for WebRTC peer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DtlsPolicy {
    /// Prefer DTLS 1.3 (RFC 9147) via `dimpl`'s hybrid auto-sensing handshake,
    /// falling back to DTLS 1.2 only when the remote peer does not offer DTLS 1.3.
    #[default]
    AutoPrefer13,
    /// Require DTLS 1.3 (RFC 9147) strictly; reject DTLS 1.2 peers.
    Require13,
    /// Legacy DTLS 1.2 mode (primarily for interop testing against DTLS 1.2 peers).
    Legacy12,
}

impl DtlsPolicy {
    pub fn to_str0m(self) -> DtlsVersion {
        match self {
            Self::AutoPrefer13 => DtlsVersion::Auto,
            Self::Require13 => DtlsVersion::Dtls13,
            Self::Legacy12 => DtlsVersion::Dtls12,
        }
    }
}

/// The DTLS protocol version actually negotiated on a live WebRTC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsNegotiated {
    Dtls13,
    Dtls12,
    Other(u16),
}

impl DtlsNegotiated {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dtls13 => "DTLS 1.3",
            Self::Dtls12 => "DTLS 1.2",
            Self::Other(_) => "DTLS",
        }
    }

    pub fn path_label(self) -> &'static str {
        match self {
            Self::Dtls13 => "webrtc/dtls1.3",
            Self::Dtls12 => "webrtc/dtls1.2",
            Self::Other(_) => "webrtc/dtls",
        }
    }
}

/// The key exchange group a live DTLS session agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsKeyExchange {
    /// Hybrid post-quantum ML-KEM-768 + X25519 (draft-ietf-tls-ecdhe-mlkem).
    X25519MlKem768,
    X25519,
    P256,
    P384,
    Other(u16),
}

impl DtlsKeyExchange {
    fn from_wire(raw: u16) -> Option<Self> {
        match raw {
            0 => None,
            0x11EC => Some(Self::X25519MlKem768),
            29 => Some(Self::X25519),
            23 => Some(Self::P256),
            24 => Some(Self::P384),
            other => Some(Self::Other(other)),
        }
    }

    /// True when the session keys resist a future quantum computer.
    pub fn is_post_quantum(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::X25519 => "x25519",
            Self::P256 => "secp256r1",
            Self::P384 => "secp384r1",
            Self::Other(_) => "other",
        }
    }
}

const VERSION_UNSET: u16 = 0;
const VERSION_DTLS12: u16 = 0xFEFD;
const VERSION_DTLS13: u16 = 0xFEFC;

fn encode_version(v: ProtocolVersion) -> u16 {
    if v == ProtocolVersion::DTLS1_3 {
        VERSION_DTLS13
    } else if v == ProtocolVersion::DTLS1_2 {
        VERSION_DTLS12
    } else {
        1
    }
}

fn decode_version(raw: u16) -> Option<DtlsNegotiated> {
    match raw {
        VERSION_UNSET => None,
        VERSION_DTLS13 => Some(DtlsNegotiated::Dtls13),
        VERSION_DTLS12 => Some(DtlsNegotiated::Dtls12),
        other => Some(DtlsNegotiated::Other(other)),
    }
}

/// What one DTLS session negotiated, filled in as the handshake progresses.
#[derive(Debug, Default)]
pub struct DtlsSlot {
    version: AtomicU16,
    key_exchange: AtomicU16,
}

impl DtlsSlot {
    pub fn version(&self) -> Option<DtlsNegotiated> {
        decode_version(self.version.load(Ordering::Acquire))
    }

    pub fn key_exchange(&self) -> Option<DtlsKeyExchange> {
        DtlsKeyExchange::from_wire(self.key_exchange.load(Ordering::Acquire))
    }
}

fn tracker_registry() -> &'static Mutex<HashMap<[u8; 32], Arc<DtlsSlot>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<[u8; 32], Arc<DtlsSlot>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cert_key(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// RAII handle that observes the negotiated DTLS version and key exchange for
/// a single peer certificate.
pub struct DtlsVersionTracker {
    key: [u8; 32],
    slot: Arc<DtlsSlot>,
}

impl DtlsVersionTracker {
    pub fn register(cert: &DtlsCert) -> Self {
        let key = cert_key(&cert.certificate);
        let slot = Arc::new(DtlsSlot::default());
        let mut map = tracker_registry().lock().unwrap_or_else(|p| p.into_inner());
        map.insert(key, slot.clone());
        Self { key, slot }
    }

    pub fn negotiated(&self) -> Option<DtlsNegotiated> {
        self.slot.version()
    }

    pub fn key_exchange(&self) -> Option<DtlsKeyExchange> {
        self.slot.key_exchange()
    }

    pub fn handle(&self) -> Arc<DtlsSlot> {
        self.slot.clone()
    }
}

impl Drop for DtlsVersionTracker {
    fn drop(&mut self) {
        let mut map = tracker_registry().lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&self.key);
    }
}

/// Generate a fresh self-signed ECDSA P-256 certificate in DER format using pure-Rust `rcgen` (`ring`).
pub fn generate_dtls_certificate() -> Option<DtlsCert> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).ok()?;
    let mut params = CertificateParams::new(Vec::<String>::new()).ok()?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "AutoYou Connect".to_string());
    dn.push(DnType::CommonName, "AutoYou Connect DTLS Peer".to_string());
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;

    let not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let not_after = not_before + time::Duration::days(365);
    params.not_before = not_before;
    params.not_after = not_after;

    let mut serial = [0u8; 16];
    SystemRandom::new().fill(&mut serial).ok()?;
    serial[0] &= 0x7F;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }
    params.serial_number = Some(serial.to_vec().into());

    let cert = params.self_signed(&key_pair).ok()?;
    Some(DtlsCert { certificate: cert.der().to_vec(), private_key: key_pair.serialize_der() })
}

/// Pure-Rust `str0m` crypto provider with `dimpl` DTLS 1.3 + DTLS 1.2 support.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static DTLS: AutoYouDtlsProvider = AutoYouDtlsProvider { handshake_timeout: None };
    PROVIDER.get_or_init(|| provider(&DTLS)).clone()
}

/// Peer Link waits while a person carries the reply back to the first device.
/// The library's default 40 seconds can expire before the answer arrives.
pub(crate) fn peer_link_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static DTLS: AutoYouDtlsProvider = AutoYouDtlsProvider { handshake_timeout: Some(crate::rtc_peer::PEER_LINK_WAIT) };
    PROVIDER.get_or_init(|| provider(&DTLS)).clone()
}

fn provider(dtls: &'static AutoYouDtlsProvider) -> Arc<CryptoProvider> {
    static SRTP: PureRustSrtpProvider = PureRustSrtpProvider;
    static SHA1_HMAC: PureRustSha1HmacProvider = PureRustSha1HmacProvider;
    static SHA1: PureRustSha1Provider = PureRustSha1Provider;
    static SHA256: PureRustSha256Provider = PureRustSha256Provider;
    Arc::new(CryptoProvider {
        srtp_provider: &SRTP,
        sha1_hmac_provider: &SHA1_HMAC,
        sha1_provider: &SHA1,
        sha256_provider: &SHA256,
        dtls_provider: dtls,
    })
}

#[derive(Debug)]
struct AutoYouDtlsProvider {
    handshake_timeout: Option<Duration>,
}

impl DtlsProvider for AutoYouDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        generate_dtls_certificate()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let key = cert_key(&cert.certificate);
        let tracker = tracker_registry().lock().unwrap_or_else(|p| p.into_inner()).get(&key).cloned();

        let dimpl_cert = dimpl::DtlsCertificate { certificate: cert.certificate.clone(), private_key: cert.private_key.clone() };
        let mut builder = dimpl::Config::builder().use_server_cookie(false);
        if let Some(timeout) = self.handshake_timeout {
            builder = builder.handshake_timeout(timeout);
        }
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        let config = Arc::new(builder.build().map_err(|e| CryptoError::Other(format!("dimpl config error: {e}")))?);
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, dimpl_cert, now),
            other => return Err(CryptoError::Other(format!("unsupported DTLS version: {other}"))),
        };
        Ok(Box::new(TrackedDtlsInstance { dtls, tracker }))
    }
}

struct TrackedDtlsInstance {
    dtls: dimpl::Dtls,
    tracker: Option<Arc<DtlsSlot>>,
}

impl TrackedDtlsInstance {
    fn record_version(&self) {
        let Some(slot) = &self.tracker else { return };
        if let Some(ver) = self.dtls.protocol_version() {
            slot.version.store(encode_version(ver), Ordering::Release);
        }
        if let Some(group) = self.dtls.negotiated_kx_group() {
            slot.key_exchange.store(group.as_u16(), Ordering::Release);
        }
    }
}

impl std::fmt::Debug for TrackedDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedDtlsInstance").field("protocol_version", &self.dtls.protocol_version()).finish()
    }
}

impl DtlsInstance for TrackedDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        let res = self.dtls.handle_packet(packet);
        self.record_version();
        res
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        let out = self.dtls.poll_output(buf);
        self.record_version();
        out
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        let res = self.dtls.handle_timeout(now);
        self.record_version();
        res
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

// ---------- SHA-1 / HMAC-SHA-1 / SHA-256 ----------

#[derive(Debug)]
struct PureRustSha1Provider;

impl Sha1Provider for PureRustSha1Provider {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        Sha1::digest(data).into()
    }
}

#[derive(Debug)]
struct PureRustSha1HmacProvider;

impl Sha1HmacProvider for PureRustSha1HmacProvider {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let mut mac = HmacSha1::new_from_slice(key).expect("HMAC key");
        for payload in payloads {
            mac.update(payload);
        }
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes);
        out
    }
}

#[derive(Debug)]
struct PureRustSha256Provider;

impl Sha256Provider for PureRustSha256Provider {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

// ---------- SRTP (AES-128-CM-SHA1-80, AEAD-AES-128-GCM, AEAD-AES-256-GCM) ----------

struct Aes128CmCipher {
    key: [u8; 16],
}

impl std::fmt::Debug for Aes128CmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes128CmCipher").finish()
    }
}

impl Aes128CmSha1_80Cipher for Aes128CmCipher {
    fn encrypt(&mut self, iv: &[u8; 16], input: &[u8], output: &mut [u8]) -> Result<(), CryptoError> {
        let mut cipher = Aes128Ctr::new(&self.key.into(), iv.into());
        output[..input.len()].copy_from_slice(input);
        cipher.apply_keystream(&mut output[..input.len()]);
        Ok(())
    }

    fn decrypt(&mut self, iv: &[u8; 16], input: &[u8], output: &mut [u8]) -> Result<(), CryptoError> {
        self.encrypt(iv, input, output)
    }
}

struct Aead128GcmCipher {
    cipher: Aes128Gcm,
}

impl std::fmt::Debug for Aead128GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aead128GcmCipher").finish()
    }
}

impl AeadAes128GcmCipher for Aead128GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from(*iv);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-128-GCM encrypt failed: {e:?}")))?;
        output[..ct.len()].copy_from_slice(&ct);
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes128Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let nonce = Nonce::from(*iv);
        let owned;
        let aad = if aads.len() == 1 {
            aads[0]
        } else {
            owned = aads.concat();
            &owned
        };
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-128-GCM decrypt failed: {e:?}")))?;
        output[..pt.len()].copy_from_slice(&pt);
        Ok(pt.len())
    }
}

struct Aead256GcmCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for Aead256GcmCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aead256GcmCipher").finish()
    }
}

impl AeadAes256GcmCipher for Aead256GcmCipher {
    fn encrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let nonce = Nonce::from(*iv);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-256-GCM encrypt failed: {e:?}")))?;
        output[..ct.len()].copy_from_slice(&ct);
        Ok(())
    }

    fn decrypt(
        &mut self,
        iv: &[u8; AeadAes256Gcm::IV_LEN],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let nonce = Nonce::from(*iv);
        let owned;
        let aad = if aads.len() == 1 {
            aads[0]
        } else {
            owned = aads.concat();
            &owned
        };
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: input, aad })
            .map_err(|e| CryptoError::Other(format!("AES-256-GCM decrypt failed: {e:?}")))?;
        output[..pt.len()].copy_from_slice(&pt);
        Ok(pt.len())
    }
}

#[derive(Debug)]
struct Supported128Cm;
impl SupportedAes128CmSha1_80 for Supported128Cm {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(Aes128CmCipher { key })
    }
}

#[derive(Debug)]
struct Supported128Gcm;
impl SupportedAeadAes128Gcm for Supported128Gcm {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(Aead128GcmCipher { cipher: Aes128Gcm::new(&key.into()) })
    }
}

#[derive(Debug)]
struct Supported256Gcm;
impl SupportedAeadAes256Gcm for Supported256Gcm {
    fn create_cipher(&self, key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(Aead256GcmCipher { cipher: Aes256Gcm::new(&key.into()) })
    }
}

#[derive(Debug)]
struct PureRustSrtpProvider;

impl SrtpProvider for PureRustSrtpProvider {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &Supported128Cm
    }
    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &Supported128Gcm
    }
    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &Supported256Gcm
    }
    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        use aes_09::cipher::{BlockCipherEncrypt, KeyInit};
        let cipher = aes_09::Aes128::new(key.try_into().expect("AES-128 key"));
        let mut b1 = Array::try_from(&input[0..16]).expect("AES block");
        cipher.encrypt_block(&mut b1);
        output[0..16].copy_from_slice(&b1);
        let mut b2 = Array::from([0x10u8; 16]);
        cipher.encrypt_block(&mut b2);
        output[16..32].copy_from_slice(&b2);
    }
    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        use aes_09::cipher::{BlockCipherEncrypt, KeyInit};
        let cipher = aes_09::Aes256::new(key.try_into().expect("AES-256 key"));
        let mut b1 = Array::try_from(&input[0..16]).expect("AES block");
        cipher.encrypt_block(&mut b1);
        output[0..16].copy_from_slice(&b1);
        let mut b2 = Array::from([0x10u8; 16]);
        cipher.encrypt_block(&mut b2);
        output[16..32].copy_from_slice(&b2);
    }
}
