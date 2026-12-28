// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The joining side: redeem a Connect ticket (or an AutoYou-Server pairing
//! answer), prove the password/authenticator when asked, verify the host's
//! challenge, and remember the host for key-pinned reconnection.

use crate::{ConnectError, Link, LinkConnector, SharedLink, enroll, session::Session};
use autoyou_connect_auth::{
    password::{client_proof, server_proof_matches},
    random_bytes,
    store::{ClientState, KnownHost, StateDir},
};
use autoyou_connect_wire::{
    PAIR_ALPN, Principal, SESSION_ALPN, VerifiedPrincipal,
    auth::{AuthMessage, AuthMethod, b64, password_transcript, unb64, unb64_32},
    endpoint_bytes, endpoint_string,
    enrollment::{Challenge, Kind, Message, Record},
    grant::{ClientGrant, PairingAnswer},
    now_ms, proof_eq, scope,
    ticket::ConnectTicket,
};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Secrets the user types when a host asks for them.
#[derive(Clone, Default)]
pub struct Credentials {
    pub password: Option<Zeroizing<String>>,
    pub totp: Option<String>,
}

impl Credentials {
    pub fn none() -> Self {
        Self::default()
    }
    pub fn password(password: &str) -> Self {
        Self { password: Some(Zeroizing::new(password.to_string())), totp: None }
    }
    pub fn with_totp(mut self, code: &str) -> Self {
        self.totp = Some(code.trim().replace(' ', ""));
        self
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("totp", &self.totp.as_ref().map(|_| "***"))
            .finish()
    }
}

/// What the host told us in its challenge.
#[derive(Debug, Clone)]
pub struct HostSummary {
    pub endpoint_id: String,
    pub name: Option<String>,
    pub services: Vec<String>,
    pub scopes: Vec<String>,
    /// The host relays a group conversation and presence (a space).
    pub space: bool,
    pub capabilities: Map<String, Value>,
}

pub enum JoinOutcome {
    Session(Session, HostSummary),
    /// The host paired us and closed the link (AutoYou-Server behaviour);
    /// call [`ClientRegistry::reconnect`].
    Paired(HostSummary),
}

struct Admitted {
    generation: u64,
    challenge: Challenge,
}

enum Step {
    Session(Admitted),
    PairedOnly(Challenge),
}

/// The client's memory of paired hosts.
pub struct ClientRegistry {
    dir: StateDir,
    state: Mutex<ClientState>,
    local_id: [u8; 32],
    local_text: String,
    /// What a host may do on this device: by default it may chat, call, send
    /// files and open streams to services this device chooses to share.
    pub allow_scopes: Vec<String>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl ClientRegistry {
    pub fn open(dir: StateDir, local_id: [u8; 32]) -> Result<Self, ConnectError> {
        let state = dir.load_client()?;
        Ok(Self {
            dir,
            state: Mutex::new(state),
            local_id,
            local_text: endpoint_string(&local_id)?,
            allow_scopes: vec![
                scope::CHAT.into(),
                scope::MEDIA.into(),
                scope::FILES.into(),
                scope::BROWSER.into(),
                scope::PEER.into(),
                scope::PAP.into(),
            ],
        })
    }

    pub fn hosts(&self) -> Vec<(String, KnownHost)> {
        lock(&self.state).hosts.iter().map(|(id, host)| (id.clone(), host.clone())).collect()
    }

    pub fn forget(&self, host_id: &str) -> Result<bool, ConnectError> {
        let mut state = lock(&self.state);
        let removed = state.hosts.remove(host_id).is_some();
        self.dir.save_client(&state)?;
        Ok(removed)
    }

    /// Pair with (or reconnect to) the host in a Connect ticket.
    pub async fn join(
        &self,
        connector: &dyn LinkConnector,
        ticket: &ConnectTicket,
        credentials: &Credentials,
    ) -> Result<JoinOutcome, ConnectError> {
        ticket.validate()?;
        if ticket.expired(now_ms()) {
            return Err(ConnectError::Denied("this ticket has expired".into()));
        }
        let host_id = ticket.endpoint_id()?;
        let link = connector.connect(&ticket.endpoint, PAIR_ALPN).await?;
        self.check_remote(&*link, &host_id)?;
        let secret = ticket.secret_bytes()?;
        self.pair_on(link, &host_id, &ticket.endpoint, &secret, credentials).await
    }

    /// Redeem an AutoYou-Server pairing answer (issued after the server's
    /// own password + authenticator verification).
    pub async fn join_answer(&self, connector: &dyn LinkConnector, answer_json: &str) -> Result<JoinOutcome, ConnectError> {
        let answer = PairingAnswer::from_json(answer_json, &self.local_text, now_ms())?;
        let link = connector.connect(&answer.ticket, PAIR_ALPN).await?;
        self.check_remote(&*link, &answer.endpoint_id)?;
        self.pair_on(link, &answer.endpoint_id, &answer.ticket, &answer.secret()?, &Credentials::none()).await
    }

    async fn pair_on(
        &self,
        link: SharedLink,
        host_id: &str,
        route: &str,
        secret: &[u8; 32],
        credentials: &Credentials,
    ) -> Result<JoinOutcome, ConnectError> {
        enroll::send(&*link, &Record::Enrollment(Message::redeem(secret))).await?;
        let result = self.handshake(&*link, credentials, 0, true).await;
        match result {
            Ok(Step::Session(admitted)) => {
                let summary = self.remember(host_id, route, &admitted.challenge, admitted.generation)?;
                Ok(JoinOutcome::Session(self.start(link, admitted, &summary)?, summary))
            }
            Ok(Step::PairedOnly(challenge)) => {
                let generation = challenge.generation;
                let summary = self.remember(host_id, route, &challenge, generation)?;
                link.close(0, "paired");
                Ok(JoinOutcome::Paired(summary))
            }
            Err(error) => {
                link.close(1, &error.to_string());
                Err(error)
            }
        }
    }

    /// Open a session with a host this device already paired with.
    pub async fn reconnect(
        &self,
        connector: &dyn LinkConnector,
        host_id: &str,
        credentials: &Credentials,
    ) -> Result<(Session, HostSummary), ConnectError> {
        let known = lock(&self.state).hosts.get(host_id).cloned().ok_or(ConnectError::NeedsPairing)?;
        let link = connector.connect(&known.endpoint_ticket, SESSION_ALPN).await?;
        self.check_remote(&*link, host_id)?;
        match self.handshake(&*link, credentials, known.generation_floor, false).await {
            Ok(Step::Session(admitted)) => {
                let summary = self.remember(host_id, &known.endpoint_ticket, &admitted.challenge, admitted.generation)?;
                Ok((self.start(link, admitted, &summary)?, summary))
            }
            Ok(Step::PairedOnly(_)) => Err(ConnectError::Denied("unexpected pairing on a session link".into())),
            Err(error) => {
                link.close(1, &error.to_string());
                Err(error)
            }
        }
    }

    /// Run enrollment as the initiator on an already-open link (used by the
    /// WebRTC transport and by embedders with their own link).
    pub async fn admit_link(
        &self,
        link: SharedLink,
        secret: Option<[u8; 32]>,
        route: &str,
        credentials: &Credentials,
    ) -> Result<(Session, HostSummary), ConnectError> {
        let host_id = endpoint_string(&link.info().remote_id)?;
        if let Some(secret) = secret {
            match self.pair_on(link, &host_id, route, &secret, credentials).await? {
                JoinOutcome::Session(session, summary) => Ok((session, summary)),
                JoinOutcome::Paired(_) => Err(ConnectError::Denied("host closed the pairing link".into())),
            }
        } else {
            let floor = lock(&self.state).hosts.get(&host_id).map(|h| h.generation_floor).ok_or(ConnectError::NeedsPairing)?;
            match self.handshake(&*link, credentials, floor, false).await? {
                Step::Session(admitted) => {
                    let summary = self.remember(&host_id, route, &admitted.challenge, admitted.generation)?;
                    Ok((self.start(link, admitted, &summary)?, summary))
                }
                Step::PairedOnly(_) => Err(ConnectError::Denied("unexpected pairing".into())),
            }
        }
    }

    fn check_remote(&self, link: &dyn Link, expected: &str) -> Result<(), ConnectError> {
        let expected = endpoint_bytes(expected)?;
        let info = link.info();
        if info.remote_id != expected || !info.initiator || info.local_id != self.local_id {
            link.close(1, "unexpected peer");
            return Err(ConnectError::Denied("connected to an unexpected endpoint".into()));
        }
        Ok(())
    }

    async fn handshake(
        &self,
        link: &dyn Link,
        credentials: &Credentials,
        floor: u64,
        pairing: bool,
    ) -> Result<Step, ConnectError> {
        let info = link.info().clone();
        let remote_text = endpoint_string(&info.remote_id)?;
        let mut budget = enroll::MAX_PREAUTH_FRAMES;
        let mut alpn: &[u8] = if pairing { PAIR_ALPN } else { SESSION_ALPN };
        let mut in_pairing = pairing;
        let mut expected_server_proof: Option<[u8; 32]> = None;
        let mut pending: Option<(Challenge, [u8; 32])> = None;
        let mut paired: Option<Challenge> = None;
        let mut floor = floor;
        loop {
            let record = match enroll::recv(link, &mut budget).await {
                Ok(record) => record,
                // An AutoYou-Server host closes the link after pairing `Ready`.
                Err(error) => return paired.take().map(Step::PairedOnly).ok_or(error),
            };
            match record {
                Record::Auth(AuthMessage::AuthChallenge { methods, salt, kdf, nonce, .. }) => {
                    let password = credentials.password.clone().ok_or(ConnectError::PasswordRequired)?;
                    let totp = if methods.contains(&AuthMethod::Totp) {
                        Some(credentials.totp.clone().ok_or(ConnectError::TotpRequired)?)
                    } else {
                        None
                    };
                    let salt = unb64(&salt)?;
                    let server_nonce = unb64_32(&nonce)?;
                    let client_nonce: [u8; 32] = random_bytes()?;
                    let transcript = password_transcript(
                        &info.exporter,
                        &info.local_id,
                        &info.remote_id,
                        &server_nonce,
                        &client_nonce,
                        &salt,
                        &kdf,
                        &info.protocol,
                    );
                    // Argon2id is deliberately slow: keep it off the IO threads.
                    let (proof, server) = tokio::task::spawn_blocking(move || client_proof(&password, &salt, &kdf, &transcript))
                        .await
                        .map_err(|_| ConnectError::Invalid("password task".into()))??;
                    expected_server_proof = Some(server);
                    let proof =
                        AuthMessage::AuthProof { version: 1, client_nonce: b64(&client_nonce), client_proof: b64(&proof), totp };
                    enroll::send(link, &Record::Auth(proof)).await?;
                }
                Record::Auth(AuthMessage::AuthResult { ok: false, retry_after_ms, .. }) => {
                    return Err(match retry_after_ms {
                        Some(ms) => ConnectError::RateLimited(ms),
                        None if !pairing => ConnectError::NeedsPairing,
                        None => ConnectError::Denied("the host rejected the ticket or credentials".into()),
                    });
                }
                Record::Enrollment(Message { kind: Kind::Challenge, challenge: Some(challenge), .. }) if pending.is_none() => {
                    self.validate_challenge(&challenge, &remote_text, floor, in_pairing)?;
                    if let Some(expected) = &expected_server_proof {
                        let received = challenge
                            .capabilities
                            .get("server_proof")
                            .and_then(Value::as_str)
                            .map(unb64)
                            .transpose()?
                            .unwrap_or_default();
                        if !server_proof_matches(expected, &received) {
                            return Err(ConnectError::ServerProofMismatch);
                        }
                    }
                    let digest = challenge.binding_for_alpn(&info.exporter, &info.local_id, &info.remote_id, alpn)?;
                    enroll::send(link, &Record::Enrollment(Message::confirm(&digest))).await?;
                    pending = Some((challenge, digest));
                }
                Record::Enrollment(Message { kind: Kind::Ready, binding: Some(binding), .. }) => {
                    let (challenge, digest) =
                        pending.take().ok_or_else(|| ConnectError::Denied("ready without challenge".into()))?;
                    if !proof_eq(&binding, &digest) {
                        return Err(ConnectError::Denied("host readiness proof mismatch".into()));
                    }
                    if in_pairing {
                        // Ask a Connect host to continue on this link; an
                        // AutoYou-Server host closes it and we reconnect.
                        floor = challenge.generation;
                        paired = Some(challenge);
                        in_pairing = false;
                        alpn = SESSION_ALPN;
                        expected_server_proof = None;
                        enroll::send(link, &Record::Auth(AuthMessage::SessionContinue { version: 1 })).await?;
                        continue;
                    }
                    return Ok(Step::Session(Admitted { generation: challenge.generation, challenge }));
                }
                _ => return Err(ConnectError::Denied("unexpected enrollment record".into())),
            }
        }
    }

    fn validate_challenge(&self, challenge: &Challenge, remote: &str, floor: u64, pairing: bool) -> Result<(), ConnectError> {
        let now = now_ms();
        // Pairing challenges are bound to this connection's TLS exporter, so a
        // re-pair may legitimately restart at generation 1 (the server transport)
        // or continue above the old floor (Connect hosts). Session challenges
        // must always move the generation floor forward.
        if challenge.initiator_endpoint != self.local_text
            || challenge.acceptor_endpoint != remote
            || challenge.expires_at_ms <= now
            || challenge.generation == 0
            || (!pairing && challenge.generation <= floor)
        {
            return Err(ConnectError::Denied("host challenge does not match this connection".into()));
        }
        Ok(())
    }

    fn remember(&self, host_id: &str, route: &str, challenge: &Challenge, generation: u64) -> Result<HostSummary, ConnectError> {
        let text = |key: &str| challenge.capabilities.get(key).and_then(Value::as_str).map(str::to_string);
        let services: Vec<String> = challenge
            .capabilities
            .get("services")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let device_id = text("device_id").unwrap_or_else(|| self.local_text.clone());
        let owner = text("owner").unwrap_or_else(|| host_id.to_string());
        let grant = ClientGrant::connect_peer(host_id, &device_id, &owner, &challenge.scopes, challenge.expires_at_ms);
        let summary = HostSummary {
            endpoint_id: host_id.to_string(),
            name: text("host_name"),
            services: services.clone(),
            scopes: challenge.scopes.clone(),
            space: challenge.capabilities.get("space").and_then(Value::as_bool).unwrap_or(false),
            capabilities: challenge.capabilities.clone(),
        };
        // Prefer the host's current route when it names the same endpoint.
        let route = text("route")
            .filter(|fresh| autoyou_connect_wire::identity::ticket_endpoint(fresh).ok() == endpoint_bytes(host_id).ok())
            .unwrap_or_else(|| route.to_string());
        let mut state = lock(&self.state);
        let paired_at_ms = state.hosts.get(host_id).map(|h| h.paired_at_ms).unwrap_or_else(now_ms);
        state.hosts.insert(
            host_id.to_string(),
            KnownHost {
                name: summary.name.clone(),
                endpoint_ticket: route,
                grant,
                generation_floor: generation,
                services,
                paired_at_ms,
            },
        );
        self.dir.save_client(&state)?;
        Ok(summary)
    }

    fn start(&self, link: SharedLink, admitted: Admitted, summary: &HostSummary) -> Result<Session, ConnectError> {
        // The host may act on this device only within `allow_scopes`.
        let principal = Principal {
            endpoint_id: summary.endpoint_id.clone(),
            device_id: summary.endpoint_id.clone(),
            owner_id: summary.endpoint_id.clone(),
            conversation_id: format!("connect:{}", summary.endpoint_id),
            generation: admitted.generation,
            authorization_epoch: admitted.challenge.authorization_epoch,
            expires_at_ms: admitted.challenge.expires_at_ms,
            scopes: self.allow_scopes.clone(),
        };
        let principal: VerifiedPrincipal = principal.try_into()?;
        Ok(Session::start(link, crate::SessionRole::Client, principal, summary.name.clone()))
    }
}

/// Convenience for embedders holding a shared registry.
pub type SharedRegistry = Arc<ClientRegistry>;
