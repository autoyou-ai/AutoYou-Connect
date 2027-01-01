// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Security building blocks for AutoYou Connect.
//!
//! * [`password`]: Argon2id + SCRAM-style mutual proof bound to the transport
//!   exporter. The host stores only a verifier; a stolen host file does not
//!   let anyone log in, and the password never crosses the wire.
//! * [`totp`]: RFC 6238 authenticator codes (Google Authenticator, 1Password,
//!   Microsoft Authenticator, AutoYou-Server's own authenticator) with replay
//!   rejection.
//! * [`limiter`]: per-peer and global back-off for failed proofs.
//! * [`store`]: the persisted identity, host policy, peer grants and the
//!   client's known hosts, all under one state directory that honours
//!   `AUTOYOU_TEST_ROOT`.

pub mod limiter;
pub mod password;
pub mod store;
pub mod totp;

pub use autoyou_connect_wire::ticket::SecurityMode;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid security parameters")]
    Invalid,
    #[error("authentication failed")]
    Denied,
    #[error("too many attempts; retry in {0} ms")]
    RateLimited(u64),
    #[error("state storage failed: {0}")]
    Storage(String),
    #[error("random number generator unavailable")]
    Random,
}

/// Fill `out` from the operating system CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], AuthError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).map_err(|_| AuthError::Random)?;
    Ok(out)
}

/// Constant-time equality comparison for secret byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
