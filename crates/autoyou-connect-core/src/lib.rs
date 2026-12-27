// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Connect sessions, independent of the transport.
//!
//! * [`link`]: the `Link` trait Iroh and WebRTC implement.
//! * [`host`]: the host's authority — security mode, invitations, password
//!   and authenticator checks, peer grants — and its side of enrollment.
//! * [`client`]: the joining side — tickets, AutoYou-Server pairing answers,
//!   known hosts and reconnection.
//! * [`session`]: an admitted two-way session — chat, call control, ping/RTT,
//!   media frames and flow-controlled byte streams.

pub mod client;
mod enroll;
pub mod host;
pub mod link;
pub mod session;
mod streams;

pub use autoyou_connect_auth as auth;
pub use autoyou_connect_wire as wire;
pub use client::{ClientRegistry, Credentials, JoinOutcome};
pub use host::{Approver, HostAuthority, PairingRequest};
pub use link::{Delivery, Link, LinkAcceptor, LinkConnector, LinkError, LinkInfo, SharedLink, memory_pair};
pub use session::{EnvelopeHandler, IncomingStream, Session, SessionEvent, SessionRole};
pub use streams::ConnectStream;

use autoyou_connect_auth::AuthError;
use autoyou_connect_wire::ProtocolError;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ConnectError {
    #[error(transparent)]
    Link(#[from] LinkError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error("authentication failed: {0}")]
    Denied(String),
    #[error("this host requires the share password")]
    PasswordRequired,
    #[error("this host requires an authenticator code")]
    TotpRequired,
    #[error("this device is not paired with the host; use a new ticket")]
    NeedsPairing,
    #[error("too many attempts; retry in {0} ms")]
    RateLimited(u64),
    #[error("the host did not prove knowledge of the password")]
    ServerProofMismatch,
    #[error("timed out")]
    Timeout,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("storage: {0}")]
    Storage(String),
}

impl From<AuthError> for ConnectError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Denied => Self::Denied("credentials rejected".into()),
            AuthError::RateLimited(ms) => Self::RateLimited(ms),
            AuthError::Storage(message) => Self::Storage(message),
            AuthError::Invalid => Self::Invalid("security parameters".into()),
            AuthError::Random => Self::Invalid("random number generator".into()),
        }
    }
}
