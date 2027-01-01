// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The joining side: redeem a Connect ticket (or an AutoYou-Server pairing
//! answer), prove the password/authenticator when asked, verify the host's
//! challenge, and remember the host for key-pinned reconnection.

use crate::{ConnectError, Link, LinkConnector, SharedLink, enroll, session::Session};
use autoyou_connect_auth::{
    password::{client_proof, server_proof_matches},
    random_bytes,
    store::{ClientState, HostProtocol, KnownHost, StateDir},
};
use autoyou_connect_wire::{
    PAIR_ALPN, Principal, ROOM_PAIR_ALPN, ROOM_SESSION_ALPN, SESSION_ALPN, VerifiedPrincipal,
    auth::{AuthMessage, AuthMethod, b64, password_transcript, unb64, unb64_32},
    endpoint_bytes, endpoint_string,
    enrollment::{Challenge, Kind, Message, Record},
    grant::{ClientGrant, PairingAnswer},
    now_ms, proof_eq, scope,
    ticket::ConnectTicket,
};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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

#[derive(Clone, Copy)]
struct ServerApproval<'a> {
    grant: &'a ClientGrant,
    capabilities: Option<&'a Map<String, Value>>,
}

fn server_approval(known: &KnownHost) -> Option<ServerApproval<'_>> {
    (known.protocol == HostProtocol::AutoYouServer).then_some(ServerApproval { grant: &known.grant, capabilities: None })
}

fn enrollment_protocol(pairing: bool, approval: Option<ServerApproval<'_>>) -> &'static [u8] {
    match (pairing, approval.is_some_and(|approval| approval.grant.origin_transport == "room")) {
        (true, true) => ROOM_PAIR_ALPN,
        (false, true) => ROOM_SESSION_ALPN,
        (true, false) => PAIR_ALPN,
        (false, false) => SESSION_ALPN,
    }
}

fn native_generation_floor(known: Option<&KnownHost>, grant: &ClientGrant, admitted: Option<u64>) -> Result<u64, ConnectError> {
    let floor = known.map_or(0, |known| known.generation_floor);
    if let Some(known) = known {
        let current = &known.grant;
        if known.protocol != HostProtocol::AutoYouServer
            || grant.endpoint_id != current.endpoint_id
            || grant.device_id != current.device_id
            || grant.owner_key != current.owner_key
            || grant.canonical_user_id != current.canonical_user_id
            || grant.conversation_key != current.conversation_key
            || grant.authorization_epoch < current.authorization_epoch
        {
            return Err(ConnectError::Denied("server approval changes the saved association".into()));
        }
        if admitted.is_some()
            && (grant.authorization_epoch != current.authorization_epoch
                || grant.expires_at_ms > current.expires_at_ms
                || grant.scopes.iter().any(|scope| !current.scopes.contains(scope)))
        {
            return Err(ConnectError::Denied("server approval changed during admission".into()));
        }
    } else if admitted.is_some() {
        return Err(ConnectError::NeedsPairing);
    }
    match admitted {
        Some(generation) if generation > floor => Ok(generation),
        Some(_) => Err(ConnectError::Denied("stale server session generation".into())),
        // Pairing authorizes the association; its challenge generation is not
        // an application admission. Re-pairing must still retain prior floors.
        None => Ok(floor),
    }
}

/// The exact saved association at the start of an exchange. A late reply
/// must not recreate a forgotten host or replace a newer approval.
struct HostSnapshot<'a> {
    id: &'a str,
    known: Option<KnownHost>,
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

    fn snapshot<'a>(&self, id: &'a str) -> HostSnapshot<'a> {
        HostSnapshot { id, known: lock(&self.state).hosts.get(id).cloned() }
    }

    pub fn hosts(&self) -> Vec<(String, KnownHost)> {
        lock(&self.state).hosts.iter().map(|(id, host)| (id.clone(), host.clone())).collect()
    }

    pub fn forget(&self, host_id: &str) -> Result<bool, ConnectError> {
        let mut state = lock(&self.state);
        let mut next = state.clone();
        let removed = next.hosts.remove(host_id).is_some();
        self.dir.save_client(&next)?;
        *state = next;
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
        let target = self.snapshot(&host_id);
        let link = connector.connect(&ticket.endpoint, PAIR_ALPN).await?;
        self.check_remote(&*link, &host_id)?;
        let secret = ticket.secret_bytes()?;
        self.pair_on(link, &target, &ticket.endpoint, &secret, credentials, None).await
    }

    /// Redeem an AutoYou-Server pairing answer (issued after the server's
    /// own password + authenticator verification).
    pub async fn join_answer(&self, connector: &dyn LinkConnector, answer_json: &str) -> Result<JoinOutcome, ConnectError> {
        let answer = PairingAnswer::from_json(answer_json, &self.local_text, now_ms())?;
        let target = self.snapshot(&answer.endpoint_id);
        let approval = ServerApproval { grant: &answer.grant, capabilities: Some(&answer.capabilities) };
        let lifetime = (answer.redemption_expires_in_seconds * 1000).min(answer.grant.expires_at_ms.saturating_sub(now_ms()));
        let deadline = tokio::time::Instant::now() + Duration::from_millis(lifetime);
        let link =
            tokio::time::timeout_at(deadline, connector.connect(&answer.ticket, enrollment_protocol(true, Some(approval))))
                .await
                .map_err(|_| ConnectError::Timeout)??;
        self.check_remote(&*link, &answer.endpoint_id)?;
        let secret = Zeroizing::new(answer.secret()?);
        match tokio::time::timeout_at(
            deadline,
            self.pair_on(link.clone(), &target, &answer.ticket, &secret, &Credentials::none(), Some(&answer)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                link.close(1, "pairing timed out");
                Err(ConnectError::Timeout)
            }
        }
    }

    async fn pair_on(
        &self,
        link: SharedLink,
        target: &HostSnapshot<'_>,
        route: &str,
        secret: &[u8; 32],
        credentials: &Credentials,
        answer: Option<&PairingAnswer>,
    ) -> Result<JoinOutcome, ConnectError> {
        let approval = answer.map(|answer| ServerApproval { grant: &answer.grant, capabilities: Some(&answer.capabilities) });
        let result: Result<JoinOutcome, ConnectError> = async {
            let mut exchange = enroll::Exchange::new();
            enroll::send(&*link, &Record::Enrollment(Message::redeem(secret)), &mut exchange).await?;
            match self.handshake(&*link, credentials, 0, true, approval, &mut exchange).await? {
                Step::Session(admitted) => {
                    let summary = self.remember(target, route, &admitted.challenge, Some(admitted.generation), approval)?;
                    Ok(JoinOutcome::Session(self.start(link.clone(), admitted, &summary)?, summary))
                }
                Step::PairedOnly(challenge) => {
                    let summary = self.remember(target, route, &challenge, None, approval)?;
                    link.close(0, "paired");
                    Ok(JoinOutcome::Paired(summary))
                }
            }
        }
        .await;
        if let Err(error) = &result {
            link.close(1, &error.to_string());
        }
        result
    }

    /// Open a session with a host this device already paired with.
    pub async fn reconnect(
        &self,
        connector: &dyn LinkConnector,
        host_id: &str,
        credentials: &Credentials,
    ) -> Result<(Session, HostSummary), ConnectError> {
        let target = self.snapshot(host_id);
        let known = target.known.as_ref().ok_or(ConnectError::NeedsPairing)?;
        let approval = server_approval(known);
        if let Some(approval) = approval {
            approval.grant.validate(now_ms())?;
            if approval.grant.endpoint_id != host_id {
                return Err(ConnectError::NeedsPairing);
            }
        }
        let link = connector.connect(&known.endpoint_ticket, enrollment_protocol(false, approval)).await?;
        self.check_remote(&*link, host_id)?;
        let result: Result<(Session, HostSummary), ConnectError> = async {
            let mut exchange = enroll::Exchange::new();
            match self.handshake(&*link, credentials, known.generation_floor, false, approval, &mut exchange).await? {
                Step::Session(admitted) => {
                    let summary =
                        self.remember(&target, &known.endpoint_ticket, &admitted.challenge, Some(admitted.generation), approval)?;
                    Ok((self.start(link.clone(), admitted, &summary)?, summary))
                }
                Step::PairedOnly(_) => Err(ConnectError::Denied("unexpected pairing on a session link".into())),
            }
        }
        .await;
        if let Err(error) = &result {
            link.close(1, &error.to_string());
        }
        result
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
        self.check_remote(&*link, &host_id)?;
        let target = self.snapshot(&host_id);
        if let Some(secret) = secret {
            match self.pair_on(link, &target, route, &secret, credentials, None).await? {
                JoinOutcome::Session(session, summary) => Ok((session, summary)),
                JoinOutcome::Paired(_) => Err(ConnectError::Denied("host closed the pairing link".into())),
            }
        } else {
            let known = target.known.as_ref().ok_or(ConnectError::NeedsPairing)?;
            let approval = server_approval(known);
            if let Some(approval) = approval {
                approval.grant.validate(now_ms())?;
                if approval.grant.endpoint_id != host_id {
                    return Err(ConnectError::NeedsPairing);
                }
            }
            let result: Result<(Session, HostSummary), ConnectError> = async {
                let mut exchange = enroll::Exchange::new();
                match self.handshake(&*link, credentials, known.generation_floor, false, approval, &mut exchange).await? {
                    Step::Session(admitted) => {
                        let summary = self.remember(&target, route, &admitted.challenge, Some(admitted.generation), approval)?;
                        Ok((self.start(link.clone(), admitted, &summary)?, summary))
                    }
                    Step::PairedOnly(_) => Err(ConnectError::Denied("unexpected pairing".into())),
                }
            }
            .await;
            if let Err(error) = &result {
                link.close(1, &error.to_string());
            }
            result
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
        approval: Option<ServerApproval<'_>>,
        exchange: &mut enroll::Exchange,
    ) -> Result<Step, ConnectError> {
        let info = link.info().clone();
        let remote_text = endpoint_string(&info.remote_id)?;
        let mut alpn = enrollment_protocol(pairing, approval);
        if info.protocol != alpn {
            return Err(ConnectError::Denied("unexpected enrollment protocol".into()));
        }
        let mut in_pairing = pairing;
        let mut expected_server_proof: Option<[u8; 32]> = None;
        let mut pending: Option<(Challenge, [u8; 32])> = None;
        let mut floor = floor;
        loop {
            let record = enroll::recv(link, exchange).await?;
            match record {
                Record::Auth(_) if approval.is_some() => {
                    return Err(ConnectError::Denied("unexpected server authentication record".into()));
                }
                Record::Auth(AuthMessage::AuthChallenge { methods, salt, kdf, nonce, .. }) => {
                    let password = credentials.password.clone().ok_or(ConnectError::PasswordRequired)?;
                    let totp = if methods.contains(&AuthMethod::Totp) {
                        // Ask again for an empty or mistyped code instead of sending it.
                        let code = credentials
                            .totp
                            .clone()
                            .filter(|c| (6..=8).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit()));
                        Some(code.ok_or(ConnectError::TotpRequired)?)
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
                    enroll::send(link, &Record::Auth(proof), exchange).await?;
                }
                Record::Auth(AuthMessage::AuthResult { ok: false, retry_after_ms, .. }) => {
                    return Err(match retry_after_ms {
                        Some(ms) => ConnectError::RateLimited(ms),
                        // A saved device may be asked to verify each connection.
                        // Rejection after that prompt ends this attempt, but does
                        // not by itself mean the device has been forgotten.
                        None if !pairing && expected_server_proof.is_some() => ConnectError::PasswordRequired,
                        None if !pairing => ConnectError::NeedsPairing,
                        None => ConnectError::Denied("the host rejected the ticket or credentials".into()),
                    });
                }
                Record::Enrollment(Message { kind: Kind::Challenge, challenge: Some(challenge), .. }) if pending.is_none() => {
                    self.validate_challenge(&challenge, &remote_text, floor, in_pairing, approval)?;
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
                    enroll::send(link, &Record::Enrollment(Message::confirm(&digest)), exchange).await?;
                    pending = Some((challenge, digest));
                }
                Record::Enrollment(Message { kind: Kind::Ready, binding: Some(binding), .. }) => {
                    let (challenge, digest) =
                        pending.take().ok_or_else(|| ConnectError::Denied("ready without challenge".into()))?;
                    if !proof_eq(&binding, &digest) {
                        return Err(ConnectError::Denied("host readiness proof mismatch".into()));
                    }
                    if in_pairing {
                        // Native server pairing finishes at the verified Ready;
                        // SessionContinue is an extension only Connect hosts speak.
                        if approval.is_some() {
                            return Ok(Step::PairedOnly(challenge));
                        }
                        floor = challenge.generation;
                        in_pairing = false;
                        alpn = SESSION_ALPN;
                        expected_server_proof = None;
                        enroll::send(link, &Record::Auth(AuthMessage::SessionContinue { version: 1 }), exchange).await?;
                        continue;
                    }
                    return Ok(Step::Session(Admitted { generation: challenge.generation, challenge }));
                }
                _ => return Err(ConnectError::Denied("unexpected enrollment record".into())),
            }
        }
    }

    fn validate_challenge(
        &self,
        challenge: &Challenge,
        remote: &str,
        floor: u64,
        pairing: bool,
        approval: Option<ServerApproval<'_>>,
    ) -> Result<(), ConnectError> {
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
        if let Some(approval) = approval {
            let grant = approval.grant;
            if challenge.authorization_epoch != grant.authorization_epoch
                || challenge.expires_at_ms > grant.expires_at_ms
                || challenge.scopes.iter().any(|scope| !grant.scopes.contains(scope))
            {
                return Err(ConnectError::Denied("server challenge exceeds the approved grant".into()));
            }
            if pairing {
                let mut expected = approval.capabilities.cloned().ok_or(ConnectError::NeedsPairing)?;
                expected.insert("device_id".into(), Value::String(grant.device_id.clone()));
                let mut actual_scopes = challenge.scopes.clone();
                actual_scopes.sort();
                let mut approved_scopes = grant.scopes.clone();
                approved_scopes.sort();
                if challenge.generation != 1
                    || challenge.expires_at_ms != grant.expires_at_ms
                    || actual_scopes != approved_scopes
                    || challenge.capabilities != expected
                {
                    return Err(ConnectError::Denied("server pairing changed its approved grant".into()));
                }
            }
        }
        Ok(())
    }

    fn remember(
        &self,
        target: &HostSnapshot<'_>,
        route: &str,
        challenge: &Challenge,
        admitted: Option<u64>,
        approval: Option<ServerApproval<'_>>,
    ) -> Result<HostSummary, ConnectError> {
        let host_id = target.id;
        let text = |key: &str| challenge.capabilities.get(key).and_then(Value::as_str).map(str::to_string);
        let services: Vec<String> = challenge
            .capabilities
            .get("services")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let device_id = text("device_id").unwrap_or_else(|| self.local_text.clone());
        let owner = text("owner").unwrap_or_else(|| host_id.to_string());
        let mut grant = if let Some(approval) = approval {
            let mut grant = approval.grant.clone();
            grant.endpoint_id = host_id.to_string();
            grant
        } else {
            ClientGrant::connect_peer(host_id, &device_id, &owner, &challenge.scopes, challenge.expires_at_ms)
        };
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
        let current = state.hosts.get(host_id);
        if current != target.known.as_ref() {
            return Err(if current.is_some() {
                ConnectError::Denied("a newer connection superseded this admission".into())
            } else {
                ConnectError::NeedsPairing
            });
        }
        let generation = if approval.is_some() {
            let generation = native_generation_floor(state.hosts.get(host_id), &grant, admitted)?;
            if admitted.is_some() {
                // A session can narrow its own limits without replacing the
                // original approval used for subsequent native admissions.
                grant = state.hosts.get(host_id).ok_or(ConnectError::NeedsPairing)?.grant.clone();
            }
            generation
        } else {
            admitted.unwrap_or(challenge.generation)
        };
        let paired_at_ms = state.hosts.get(host_id).map(|h| h.paired_at_ms).unwrap_or_else(now_ms);
        let mut next = state.clone();
        next.hosts.insert(
            host_id.to_string(),
            KnownHost {
                name: summary.name.clone(),
                endpoint_ticket: route,
                grant,
                protocol: if approval.is_some() { HostProtocol::AutoYouServer } else { HostProtocol::Connect },
                generation_floor: generation,
                services,
                paired_at_ms,
            },
        );
        self.dir.save_client(&next)?;
        *state = next;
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
