// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum key exchange for AutoYou Connect's TLS 1.3 connections.
//!
//! [`provider()`] is rustls's `ring` provider with **X25519MLKEM768** (IANA
//! group `0x11EC`, draft-ietf-tls-ecdhe-mlkem) offered first. Direct QUIC
//! (`noq`), Iroh QUIC and Connect's HTTPS clients all use it.
//!
//! * The ML-KEM-768 half is the pure-Rust `ml-kem` crate (FIPS 203), the same
//!   implementation the vendored `dimpl` uses for DTLS 1.3, so every Connect
//!   transport shares one ML-KEM. The X25519 half is `ring`'s.
//! * The shared secret is `ML-KEM key || X25519 secret` (64 bytes), so a
//!   session is at least as strong as X25519 alone even if ML-KEM were broken.
//! * A client sends the hybrid share and a plain X25519 share in the same
//!   ClientHello (rustls's `hybrid_component`). A peer without the hybrid
//!   (older Connect builds, a plain `ring` or OpenSSL 3.4 server) still
//!   finishes in one round trip with X25519; no HelloRetryRequest is needed.
//! * The hybrid is TLS 1.3 only. TLS 1.2 peers keep the classical groups.

use std::fmt;
use std::sync::{Arc, OnceLock};

use ml_kem::{Decapsulate, KeyExport};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key, sent by the client.
const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext, sent by the server.
const MLKEM768_CT_LEN: usize = 1088;
const MLKEM768_SHARED_LEN: usize = 32;
const X25519_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_LEN;
const SHARED_SECRET_LEN: usize = MLKEM768_SHARED_LEN + X25519_LEN;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The hybrid X25519MLKEM768 group, for building a custom provider.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// rustls `ring` provider with X25519MLKEM768 preferred, then X25519, P-256
/// and P-384. Shared by every Connect TLS client and server.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::ring::default_provider();
            provider.kx_groups.insert(0, X25519MLKEM768);
            Arc::new(provider)
        })
        .clone()
}

/// True when a session that negotiated `group` resists a future quantum computer.
pub fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(group, NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::MLKEM768)
}

/// Stable label for a negotiated group, matching the WebRTC DTLS labels.
pub fn group_name(group: NamedGroup) -> &'static str {
    match group {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::X25519 => "x25519",
        NamedGroup::secp256r1 => "secp256r1",
        NamedGroup::secp384r1 => "secp384r1",
        _ => "other",
    }
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

fn classical() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

/// Joins the ML-KEM key and the X25519 secret, wiping the ML-KEM copy.
fn hybrid_secret(mut mlkem: ml_kem::SharedKey, x25519: &SharedSecret) -> SharedSecret {
    let mut secret = Vec::with_capacity(SHARED_SECRET_LEN);
    secret.extend_from_slice(mlkem.as_slice());
    secret.extend_from_slice(x25519.secret_bytes());
    mlkem.as_mut_slice().zeroize();
    SharedSecret::from(secret)
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    /// Client: a fresh ML-KEM-768 key pair and X25519 key pair.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = ml_kem::Seed::from(random::<64>()?);
        let decapsulation_key = ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed);
        // The seed is the private key; the decapsulation key wipes itself on drop.
        seed.as_mut_slice().zeroize();
        let classical = classical().start()?;
        let mut share = Vec::with_capacity(CLIENT_SHARE_LEN);
        share.extend_from_slice(decapsulation_key.encapsulation_key().to_bytes().as_slice());
        share.extend_from_slice(classical.pub_key());
        Ok(Box::new(ActiveHybrid { decapsulation_key, classical, share }))
    }

    /// Server: encapsulate to the client's ML-KEM key and answer its X25519 share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ek_bytes, x25519_share) = client_share.split_at(MLKEM768_EK_LEN);
        let ek_array = ml_kem::Key::<ml_kem::ml_kem_768::EncapsulationKey>::try_from(ek_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        // FIPS 203 section 7.2 encapsulation key check (coefficients below q).
        let encapsulation_key = ml_kem::ml_kem_768::EncapsulationKey::new(&ek_array).map_err(|_| INVALID_KEY_SHARE)?;
        // FIPS 203 ML-KEM.Encaps step 1, drawn here so an RNG failure is an
        // error rather than a panic inside the handshake.
        let mut m = ml_kem::B32::from(random::<32>()?);
        let (ciphertext, mlkem) = encapsulation_key.encapsulate_deterministic(&m);
        m.as_mut_slice().zeroize();
        let classical = classical().start_and_complete(x25519_share)?;

        let mut share = Vec::with_capacity(SERVER_SHARE_LEN);
        share.extend_from_slice(ciphertext.as_slice());
        share.extend_from_slice(&classical.pub_key);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: share,
            secret: hybrid_secret(mlkem, &classical.secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    decapsulation_key: ml_kem::ml_kem_768::DecapsulationKey,
    classical: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl fmt::Debug for ActiveHybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveHybrid").field("share_len", &self.share.len()).finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for ActiveHybrid {
    /// The server chose the hybrid: decapsulate and finish X25519.
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ct_bytes, x25519_share) = server_share.split_at(MLKEM768_CT_LEN);
        let ciphertext = ml_kem::ml_kem_768::Ciphertext::try_from(ct_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        // ML-KEM uses implicit rejection: a bad ciphertext yields an unrelated
        // key, so the handshake fails at Finished rather than here.
        let mlkem = self.decapsulation_key.decapsulate(&ciphertext);
        let x25519 = self.classical.complete(x25519_share)?;
        Ok(hybrid_secret(mlkem, &x25519))
    }

    /// Lets rustls offer this X25519 share alongside the hybrid one.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    /// The server chose plain X25519.
    fn complete_hybrid_component(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange() -> (Vec<u8>, CompletedKeyExchange, SharedSecret) {
        let client = X25519MLKEM768.start().expect("client starts");
        let client_share = client.pub_key().to_vec();
        let server = X25519MLKEM768.start_and_complete(&client_share).expect("server completes");
        let client_secret = client.complete(&server.pub_key).expect("client completes");
        (client_share, server, client_secret)
    }

    #[test]
    fn both_sides_derive_the_same_64_byte_secret() {
        let (client_share, server, client_secret) = exchange();
        assert_eq!(client_share.len(), 1216);
        assert_eq!(server.pub_key.len(), 1120);
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn every_exchange_is_fresh() {
        let (share_a, _, secret_a) = exchange();
        let (share_b, _, secret_b) = exchange();
        assert_ne!(share_a, share_b);
        assert_ne!(secret_a.secret_bytes(), secret_b.secret_bytes());
    }

    #[test]
    fn x25519_share_rides_along_for_classical_servers() {
        let client = X25519MLKEM768.start().expect("client starts");
        let (group, x25519) = client.hybrid_component().expect("hybrid component");
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(x25519, &client.pub_key()[MLKEM768_EK_LEN..]);

        let server = classical().start_and_complete(x25519).expect("classical server");
        let client_secret = client.complete_hybrid_component(&server.pub_key).expect("classical completes");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn malformed_shares_are_rejected() {
        let client = X25519MLKEM768.start().expect("client starts");
        let share = client.pub_key().to_vec();
        assert!(X25519MLKEM768.start_and_complete(&share[..CLIENT_SHARE_LEN - 1]).is_err());
        assert!(X25519MLKEM768.start_and_complete(&[share.as_slice(), &[0]].concat()).is_err());
        assert!(client.complete(&[0u8; SERVER_SHARE_LEN - 1]).is_err());
    }

    #[test]
    fn invalid_encapsulation_key_is_rejected() {
        // 12-bit coefficients of 0xFFF are above q = 3329, which FIPS 203 forbids.
        let mut share = X25519MLKEM768.start().expect("client starts").pub_key().to_vec();
        share[..MLKEM768_EK_LEN].fill(0xFF);
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
    }

    #[test]
    fn low_order_x25519_point_is_rejected() {
        let mut share = X25519MLKEM768.start().expect("client starts").pub_key().to_vec();
        share[MLKEM768_EK_LEN..].fill(0);
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
    }

    #[test]
    fn tampered_ciphertext_gives_a_different_secret() {
        let client = X25519MLKEM768.start().expect("client starts");
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).expect("server completes");
        let mut tampered = server.pub_key.clone();
        tampered[0] ^= 1;
        let client_secret = client.complete(&tampered).expect("implicit rejection still returns a key");
        assert_ne!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn hybrid_is_tls13_only_and_offered_first() {
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]);
        assert!(is_post_quantum(NamedGroup::X25519MLKEM768));
        assert!(!is_post_quantum(NamedGroup::X25519));
        assert_eq!(group_name(NamedGroup::X25519MLKEM768), "X25519MLKEM768");
    }
}
