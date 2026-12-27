//! Key exchange group implementations using RustCrypto.

use p256::{PublicKey as P256PublicKey, ecdh::EphemeralSecret, elliptic_curve::Generate};
use p384::{PublicKey as P384PublicKey, ecdh::EphemeralSecret as P384EphemeralSecret};

use super::super::{ActiveKeyExchange, SupportedKxGroup};
use crate::CryptoError;
use crate::buffer::Buf;
use crate::types::NamedGroup;

/// ECDHE key exchange implementation.
enum EcdhKeyExchange {
    X25519 {
        secret: x25519_dalek::EphemeralSecret,
        public_key: Buf,
    },
    P256 {
        secret: EphemeralSecret,
        public_key: Buf,
    },
    P384 {
        secret: P384EphemeralSecret,
        public_key: Buf,
    },
}

impl std::fmt::Debug for EcdhKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EcdhKeyExchange::X25519 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::X25519")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
            EcdhKeyExchange::P256 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::P256")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
            EcdhKeyExchange::P384 { public_key, .. } => f
                .debug_struct("EcdhKeyExchange::P384")
                .field("public_key_len", &public_key.len())
                .finish_non_exhaustive(),
        }
    }
}

impl EcdhKeyExchange {
    fn new(group: NamedGroup, mut buf: Buf) -> Result<Self, CryptoError> {
        match group {
            NamedGroup::X25519 => {
                let secret = x25519_dalek::EphemeralSecret::random();
                let public_key_obj = x25519_dalek::PublicKey::from(&secret);
                buf.clear();
                buf.extend_from_slice(public_key_obj.as_bytes());
                Ok(EcdhKeyExchange::X25519 {
                    secret,
                    public_key: buf,
                })
            }
            NamedGroup::Secp256r1 => {
                let secret = EphemeralSecret::generate();
                let public_key_obj = P256PublicKey::from(&secret);
                let public_key_bytes = public_key_obj.to_sec1_bytes();
                buf.clear();
                buf.extend_from_slice(&public_key_bytes);
                Ok(EcdhKeyExchange::P256 {
                    secret,
                    public_key: buf,
                })
            }
            NamedGroup::Secp384r1 => {
                let secret = P384EphemeralSecret::generate();
                let public_key_obj = P384PublicKey::from(&secret);
                let public_key_bytes = public_key_obj.to_sec1_bytes();
                buf.clear();
                buf.extend_from_slice(&public_key_bytes);
                Ok(EcdhKeyExchange::P384 {
                    secret,
                    public_key: buf,
                })
            }
            _ => Err(CryptoError::UnsupportedKeyExchangeGroup(group)),
        }
    }
}

impl ActiveKeyExchange for EcdhKeyExchange {
    fn pub_key(&self) -> &[u8] {
        match self {
            EcdhKeyExchange::X25519 { public_key, .. } => public_key,
            EcdhKeyExchange::P256 { public_key, .. } => public_key,
            EcdhKeyExchange::P384 { public_key, .. } => public_key,
        }
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        match *self {
            EcdhKeyExchange::X25519 { secret, .. } => {
                let peer_bytes: [u8; 32] = peer_pub
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519))?;
                let peer_key = x25519_dalek::PublicKey::from(peer_bytes);
                let shared_secret = secret.diffie_hellman(&peer_key);
                // RFC 7748 §6.1: check the shared secret is not zero (low-order point)
                if !shared_secret.was_contributory() {
                    return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519));
                }
                out.clear();
                out.extend_from_slice(shared_secret.as_bytes());
                Ok(())
            }
            EcdhKeyExchange::P256 { secret, .. } => {
                let peer_key = P256PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::Secp256r1))?;
                let shared_secret = secret.diffie_hellman(&peer_key);
                out.clear();
                out.extend_from_slice(shared_secret.raw_secret_bytes().as_slice());
                Ok(())
            }
            EcdhKeyExchange::P384 { secret, .. } => {
                let peer_key = P384PublicKey::from_sec1_bytes(peer_pub)
                    .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::Secp384r1))?;
                let shared_secret = secret.diffie_hellman(&peer_key);
                out.clear();
                out.extend_from_slice(shared_secret.raw_secret_bytes().as_slice());
                Ok(())
            }
        }
    }

    fn group(&self) -> NamedGroup {
        match self {
            EcdhKeyExchange::X25519 { .. } => NamedGroup::X25519,
            EcdhKeyExchange::P256 { .. } => NamedGroup::Secp256r1,
            EcdhKeyExchange::P384 { .. } => NamedGroup::Secp384r1,
        }
    }
}

/// X25519 key exchange group.
#[derive(Debug)]
struct X25519Kx;

impl SupportedKxGroup for X25519Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::X25519, buf)?))
    }
}

/// P-256 (secp256r1) key exchange group.
#[derive(Debug)]
struct P256;

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp256r1, buf)?))
    }
}

/// P-384 (secp384r1) key exchange group.
#[derive(Debug)]
struct P384;

impl SupportedKxGroup for P384 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp384r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp384r1, buf)?))
    }
}

// ============================================================================
// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, IANA 0x11EC)
// ============================================================================
//
// Client share:  ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
// Server share:  ML-KEM-768 ciphertext (1088)       || X25519 public key (32)
// Shared secret: ML-KEM-768 shared key (32)         || X25519 shared secret (32)
//
// ML-KEM comes first for this group (unlike the other hybrids in the draft).
// The hybrid is at least as strong as X25519 alone even if ML-KEM were broken.

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_LEN;
const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_LEN;

fn os_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    use rand::{TryRng, rngs::SysRng};
    SysRng
        .try_fill_bytes(buf)
        .map_err(|_| CryptoError::OperationFailed(crate::CryptoOperation::FillRandom))
}

fn x25519_shared(
    secret: x25519_dalek::EphemeralSecret,
    peer: &[u8],
) -> Result<x25519_dalek::SharedSecret, CryptoError> {
    let peer_bytes: [u8; X25519_LEN] = peer
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_bytes));
    // RFC 7748 §6.1: reject low-order points (all-zero shared secret).
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(shared)
}

/// Client half of an X25519MLKEM768 exchange.
struct HybridMlKemClient {
    decapsulation_key: ml_kem::ml_kem_768::DecapsulationKey,
    x25519_secret: x25519_dalek::EphemeralSecret,
    public_key: Buf,
}

impl std::fmt::Debug for HybridMlKemClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridMlKemClient")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for HybridMlKemClient {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        use ml_kem::Decapsulate;
        if peer_pub.len() != HYBRID_SERVER_SHARE_LEN {
            return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
        }
        let (ct_bytes, x_pub) = peer_pub.split_at(MLKEM768_CT_LEN);
        let ciphertext = ml_kem::ml_kem_768::Ciphertext::try_from(ct_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
        let mlkem_shared = self.decapsulation_key.decapsulate(&ciphertext);
        let x_shared = x25519_shared(self.x25519_secret, x_pub)?;
        out.clear();
        out.extend_from_slice(mlkem_shared.as_slice());
        out.extend_from_slice(x_shared.as_bytes());
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// X25519MLKEM768 hybrid post-quantum key agreement group.
#[derive(Debug)]
struct X25519MlKem768Kx;

impl SupportedKxGroup for X25519MlKem768Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        use ml_kem::KeyExport;
        let mut seed = ml_kem::Seed::default();
        os_random(seed.as_mut_slice())?;
        let decapsulation_key = ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed);
        // The seed is the private key; the decapsulation key zeroizes itself.
        zeroize::Zeroize::zeroize(seed.as_mut_slice());
        let x25519_secret = x25519_dalek::EphemeralSecret::random();
        let x25519_public = x25519_dalek::PublicKey::from(&x25519_secret);

        buf.clear();
        buf.extend_from_slice(decapsulation_key.encapsulation_key().to_bytes().as_slice());
        buf.extend_from_slice(x25519_public.as_bytes());
        debug_assert_eq!(buf.len(), HYBRID_CLIENT_SHARE_LEN);
        Ok(Box::new(HybridMlKemClient {
            decapsulation_key,
            x25519_secret,
            public_key: buf,
        }))
    }

    fn server_exchange(
        &self,
        peer_pub: &[u8],
        _buf: Buf,
        server_share: &mut Buf,
        out: &mut Buf,
    ) -> Result<(), CryptoError> {
        use ml_kem::Encapsulate;
        if peer_pub.len() != HYBRID_CLIENT_SHARE_LEN {
            return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
        }
        let (ek_bytes, x_pub) = peer_pub.split_at(MLKEM768_EK_LEN);
        let ek_array = ml_kem::Key::<ml_kem::ml_kem_768::EncapsulationKey>::try_from(ek_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
        // FIPS 203 §7.2 encapsulation key check happens in `new`.
        let encapsulation_key = ml_kem::ml_kem_768::EncapsulationKey::new(&ek_array)
            .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let (ciphertext, mlkem_shared) = encapsulation_key.encapsulate_with_rng(&mut rng);

        let x25519_secret = x25519_dalek::EphemeralSecret::random();
        let x25519_public = x25519_dalek::PublicKey::from(&x25519_secret);
        let x_shared = x25519_shared(x25519_secret, x_pub)?;

        server_share.clear();
        server_share.extend_from_slice(ciphertext.as_slice());
        server_share.extend_from_slice(x25519_public.as_bytes());
        out.clear();
        out.extend_from_slice(mlkem_shared.as_slice());
        out.extend_from_slice(x_shared.as_bytes());
        Ok(())
    }
}

/// Static instances of supported key exchange groups.
static KX_GROUP_X25519MLKEM768: X25519MlKem768Kx = X25519MlKem768Kx;
static KX_GROUP_X25519: X25519Kx = X25519Kx;
static KX_GROUP_P256: P256 = P256;
static KX_GROUP_P384: P384 = P384;

/// All supported key exchange groups, in preference order. The post-quantum
/// hybrid comes first; DTLS 1.2 skips it because it is (D)TLS 1.3 only.
pub(super) static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &KX_GROUP_X25519MLKEM768,
    &KX_GROUP_X25519,
    &KX_GROUP_P256,
    &KX_GROUP_P384,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519mlkem768_client_and_server_agree() {
        let client = X25519MlKem768Kx
            .start_exchange(Buf::new())
            .expect("client key share");
        assert_eq!(client.pub_key().len(), HYBRID_CLIENT_SHARE_LEN);
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);

        let mut server_share = Buf::new();
        let mut server_secret = Buf::new();
        X25519MlKem768Kx
            .server_exchange(client.pub_key(), Buf::new(), &mut server_share, &mut server_secret)
            .expect("server encapsulates");
        assert_eq!(server_share.len(), HYBRID_SERVER_SHARE_LEN);
        assert_eq!(server_secret.len(), 64);

        let mut client_secret = Buf::new();
        client
            .complete(&server_share, &mut client_secret)
            .expect("client decapsulates");
        assert_eq!(&*client_secret, &*server_secret);
    }

    #[test]
    fn x25519mlkem768_rejects_wrong_share_lengths() {
        let mut share = Buf::new();
        let mut out = Buf::new();
        assert_eq!(
            X25519MlKem768Kx.server_exchange(&[7; 32], Buf::new(), &mut share, &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))
        );
        let client = X25519MlKem768Kx.start_exchange(Buf::new()).expect("client");
        assert_eq!(
            client.complete(&[7; 32], &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))
        );
    }

    #[test]
    fn x25519mlkem768_rejects_low_order_x25519_share() {
        let client = X25519MlKem768Kx.start_exchange(Buf::new()).expect("client");
        let mut share = Buf::new();
        let mut out = Buf::new();
        let mut tampered = client.pub_key().to_vec();
        let len = tampered.len();
        tampered[len - X25519_LEN..].fill(0);
        assert_eq!(
            X25519MlKem768Kx.server_exchange(&tampered, Buf::new(), &mut share, &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))
        );
    }

    #[test]
    fn diffie_hellman_server_exchange_matches_client() {
        let client = X25519Kx.start_exchange(Buf::new()).expect("client");
        let mut share = Buf::new();
        let mut server_secret = Buf::new();
        X25519Kx
            .server_exchange(client.pub_key(), Buf::new(), &mut share, &mut server_secret)
            .expect("server");
        let mut client_secret = Buf::new();
        client.complete(&share, &mut client_secret).expect("client completes");
        assert_eq!(&*client_secret, &*server_secret);
    }

    #[test]
    fn x25519_non_contributory_peer_key_returns_invalid_public_key() {
        let exchange = X25519Kx
            .start_exchange(Buf::new())
            .expect("start key exchange");
        let mut out = Buf::new();

        assert_eq!(
            exchange.complete(&[0; 32], &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519))
        );
    }
}
