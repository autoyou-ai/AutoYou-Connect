// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The host's authority over who may connect, and its side of enrollment.
//!
//! Pairing link (`autoyou/pair/1`):
//! `Redeem(secret)` → [password/authenticator proof] → [operator approval]
//! → `Challenge(gen 1)` → `Confirm` → persist grant → `Ready`
//! → (Connect peers) `SessionContinue` → session challenge on the same link.
//!
//! Session link (`autoyou/session/1`): known endpoint key → [password proof
//! when configured for every session] → persist generation → `Challenge` →
//! `Confirm` → `Ready` → admitted.

use crate::{ConnectError, Link, enroll};
use async_trait::async_trait;
use autoyou_connect_auth::{
    AuthError, SecurityMode,
    limiter::AttemptLimiter,
    password::PasswordVerifier,
    random_bytes,
    store::{HostState, LinkSecret, PeerRecord, StateDir, TotpRecord},
    totp::{TotpSecret, unix_seconds},
};
use autoyou_connect_wire::{
    PAIR_ALPN, Principal, SESSION_ALPN, VerifiedPrincipal,
    auth::{AuthMessage, AuthMethod, KdfParams, b64, password_transcript, unb64_32},
    endpoint_string,
    enrollment::{Challenge, Kind, Message, Record},
    grant::ClientGrant,
    now_ms, proof_eq,
    ticket::ConnectTicket,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle_eq::ct_eq32;

mod subtle_eq {
    /// Constant-time comparison of two 32-byte secrets.
    pub fn ct_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
    }
}

/// What the operator sees when a new device asks to pair.
#[derive(Debug, Clone)]
pub struct PairingRequest {
    pub endpoint_id: String,
    pub transport: &'static str,
    pub path: String,
    pub via: &'static str,
}

/// Optional human approval of new devices (dashboard prompt, mobile
/// notification). Without one, a valid ticket (and password) is enough.
#[async_trait]
pub trait Approver: Send + Sync + 'static {
    async fn approve(&self, request: &PairingRequest) -> bool;
}

struct Invitation {
    expires_at_ms: u64,
    steady_deadline: Instant,
    scopes: Vec<String>,
}

impl Invitation {
    fn active(&self, now_ms: u64, now_instant: Instant) -> bool {
        self.expires_at_ms > now_ms && now_instant < self.steady_deadline
    }
}

/// The result of a successful admission on one link.
#[derive(Debug, Clone)]
pub struct Admitted {
    pub principal: VerifiedPrincipal,
    pub generation: u64,
    pub paired_now: bool,
    pub peer_name: Option<String>,
}

pub enum AdmitOutcome {
    /// The link carries an admitted session.
    Session(Admitted),
    /// Pairing completed; the peer will reconnect for its session.
    PairedOnly(String),
}

pub struct HostAuthority {
    dir: StateDir,
    state: Mutex<HostState>,
    invitations: Mutex<HashMap<[u8; 32], Invitation>>,
    limiter: Mutex<AttemptLimiter>,
    local_id: [u8; 32],
    local_text: String,
    approver: Mutex<Option<Arc<dyn Approver>>>,
    revocations: tokio::sync::broadcast::Sender<String>,
    route: Mutex<Option<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl HostAuthority {
    pub fn open(dir: StateDir, local_id: [u8; 32], default_name: &str) -> Result<Self, ConnectError> {
        let mut state = dir.load_host(default_name)?;
        state.ensure_consistent().or_else(|_| {
            // A damaged policy falls back to the safe default, never to open.
            state.security = SecurityMode::Invite;
            state.ensure_consistent()
        })?;
        dir.save_host(&state)?;
        Ok(Self {
            dir,
            state: Mutex::new(state),
            invitations: Mutex::new(HashMap::new()),
            limiter: Mutex::new(AttemptLimiter::default()),
            local_id,
            local_text: endpoint_string(&local_id)?,
            approver: Mutex::new(None),
            revocations: tokio::sync::broadcast::channel(64).0,
            route: Mutex::new(None),
        })
    }

    /// The transport's current routing text (endpoint ticket). Peers store
    /// it at every session so reconnection follows address changes.
    pub fn set_route(&self, route: String) {
        if route.len() <= 4096 {
            *lock(&self.route) = Some(route);
        }
    }

    pub fn endpoint_id(&self) -> &str {
        &self.local_text
    }

    pub fn snapshot(&self) -> HostState {
        lock(&self.state).clone()
    }

    pub fn set_approver(&self, approver: Option<Arc<dyn Approver>>) {
        *lock(&self.approver) = approver;
    }

    /// Apply and persist a policy change atomically.
    pub fn update<R>(&self, change: impl FnOnce(&mut HostState) -> Result<R, ConnectError>) -> Result<R, ConnectError> {
        let mut state = lock(&self.state);
        let mut next = state.clone();
        let result = change(&mut next)?;
        next.ensure_consistent()?;
        self.dir.save_host(&next)?;
        *state = next;
        Ok(result)
    }

    pub fn set_name(&self, name: &str) -> Result<(), ConnectError> {
        if name.trim().is_empty() || name.len() > 128 {
            return Err(ConnectError::Invalid("name".into()));
        }
        self.update(|state| {
            state.name = name.trim().to_string();
            Ok(())
        })
    }

    /// Switch security mode. `password` is required for the password modes;
    /// enabling the authenticator returns the new secret to show as a QR code
    /// (keep an existing one with `keep_totp`).
    pub fn set_security(
        &self,
        mode: SecurityMode,
        password: Option<&str>,
        keep_totp: bool,
        kdf: KdfParams,
    ) -> Result<Option<TotpSecret>, ConnectError> {
        let verifier = match password {
            Some(password) => Some(PasswordVerifier::new(password, kdf)?),
            None => None,
        };
        self.update(|state| {
            if mode.needs_password() && verifier.is_none() && state.password.is_none() {
                return Err(ConnectError::PasswordRequired);
            }
            if let Some(verifier) = verifier {
                state.password = Some(verifier);
            }
            let mut fresh = None;
            if mode.needs_totp() && !(keep_totp && state.totp.is_some()) {
                let secret = TotpSecret::generate()?;
                state.totp = Some(TotpRecord { secret_base32: secret.to_base32(), last_step: None });
                fresh = Some(secret);
            }
            if !mode.needs_password() {
                state.password = None;
            }
            // App profiles also use the key for password-based pairing.
            if !mode.needs_totp() && !keep_totp {
                state.totp = None;
            }
            if mode != state.security || mode == SecurityMode::Invite {
                // Single-use invites replace the reusable link: one that was already sent stops working and
                // does not come back when another choice makes a new one.
                state.link = None;
            }
            state.security = mode;
            self.cancel_invitations();
            Ok(fresh)
        })
    }

    /// Commit the matched step with the key, including checks made by other
    /// local pairing routes. A concurrent rotation must invalidate old snapshots.
    pub fn consume_authenticator(&self, code: &str) -> Result<(), ConnectError> {
        self.update(|state| {
            let record = state.totp.as_mut().ok_or(ConnectError::TotpRequired)?;
            let secret = TotpSecret::from_base32(&record.secret_base32)?;
            let step = secret
                .verify(code, unix_seconds(), record.last_step)
                .ok_or_else(|| ConnectError::Denied("Use a new authenticator code".into()))?;
            record.last_step = Some(step);
            Ok(())
        })
    }

    pub fn set_password_every_session(&self, enabled: bool) -> Result<(), ConnectError> {
        self.update(|state| {
            state.password_every_session = enabled;
            Ok(())
        })
    }

    /// Make this host a space: connected peers see each other and share one
    /// group conversation.
    pub fn set_space(&self, enabled: bool) -> Result<(), ConnectError> {
        self.update(|state| {
            state.space = enabled;
            Ok(())
        })
    }

    pub fn cancel_invitations(&self) {
        lock(&self.invitations).clear();
    }

    /// Replace the reusable ticket secret; previously shared links stop working.
    pub fn rotate_link(&self, expires_at_ms: Option<u64>) -> Result<(), ConnectError> {
        self.update(|state| {
            self.cancel_invitations();
            state.link = Some(LinkSecret::generate(expires_at_ms)?);
            Ok(())
        })
    }

    /// A ticket for this host. `Invite` mode mints a new single-use secret
    /// valid for `ttl_ms` (default ten minutes); the other modes hand out the
    /// reusable link secret.
    pub fn ticket(&self, endpoint_ticket: String, ttl_ms: Option<u64>) -> Result<ConnectTicket, ConnectError> {
        let state = lock(&self.state);
        let now = now_ms();
        let (secret, expires) = if state.security == SecurityMode::Invite {
            let secret: [u8; 32] = random_bytes()?;
            let clamped_ttl = ttl_ms.unwrap_or(10 * 60 * 1000).clamp(10_000, 7 * 24 * 3600 * 1000);
            let expires = now + clamped_ttl;
            let now_inst = Instant::now();
            let steady_deadline = now_inst + Duration::from_millis(clamped_ttl);
            let mut invitations = lock(&self.invitations);
            invitations.retain(|_, invitation| invitation.active(now, now_inst));
            if invitations.len() >= 256 {
                return Err(ConnectError::Denied("too many open invitations".into()));
            }
            invitations.insert(
                Sha256::digest(secret).into(),
                Invitation { expires_at_ms: expires, steady_deadline, scopes: state.scopes.clone() },
            );
            (secret, Some(expires))
        } else {
            let link = state.link.as_ref().ok_or_else(|| ConnectError::Invalid("no link secret".into()))?;
            (link.bytes()?, link.expires_at_ms)
        };
        let mut ticket = ConnectTicket::new(endpoint_ticket, state.security, &secret);
        ticket.name = Some(state.name.clone());
        ticket.expires_at_ms = expires;
        ticket.services = state.services.keys().cloned().collect();
        Ok(ticket)
    }

    pub fn peers(&self) -> Vec<(String, PeerRecord)> {
        lock(&self.state).peers.iter().map(|(id, record)| (id.clone(), record.clone())).collect()
    }

    /// Forget a peer and disconnect its live sessions.
    pub fn revoke(&self, endpoint_id: &str) -> Result<bool, ConnectError> {
        let removed = self.update(|state| Ok(state.peers.remove(endpoint_id).is_some()))?;
        let _ = self.revocations.send(endpoint_id.to_string());
        Ok(removed)
    }

    /// Replace a paired peer's scopes (least privilege). The change applies
    /// from the peer's next session; live sessions are closed so it applies
    /// at once.
    pub fn set_peer_scopes(&self, endpoint_id: &str, scopes: &[String]) -> Result<(), ConnectError> {
        let mut scopes: Vec<String> = scopes.to_vec();
        scopes.sort();
        scopes.dedup();
        if scopes.iter().any(|s| !autoyou_connect_wire::scope::CONNECT_ALL.contains(&s.as_str())) {
            return Err(ConnectError::Invalid("unknown scope".into()));
        }
        self.update(|state| {
            let peer = state.peers.get_mut(endpoint_id).ok_or_else(|| ConnectError::Invalid("unknown peer".into()))?;
            peer.grant.scopes = scopes;
            peer.grant.authorization_epoch = peer.grant.authorization_epoch.saturating_add(1);
            Ok(())
        })?;
        let _ = self.revocations.send(endpoint_id.to_string());
        Ok(())
    }

    /// Scopes granted to peers that pair from now on.
    pub fn set_default_scopes(&self, scopes: &[String]) -> Result<(), ConnectError> {
        let mut scopes: Vec<String> = scopes.to_vec();
        scopes.sort();
        scopes.dedup();
        if scopes.is_empty() || scopes.iter().any(|s| !autoyou_connect_wire::scope::CONNECT_ALL.contains(&s.as_str())) {
            return Err(ConnectError::Invalid("unknown scope".into()));
        }
        self.update(|state| {
            state.scopes = scopes;
            Ok(())
        })
    }

    pub fn rename_peer(&self, endpoint_id: &str, name: &str) -> Result<(), ConnectError> {
        self.update(|state| {
            let peer = state.peers.get_mut(endpoint_id).ok_or_else(|| ConnectError::Invalid("unknown peer".into()))?;
            peer.name = Some(name.chars().take(128).collect());
            Ok(())
        })
    }

    pub fn subscribe_revocations(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.revocations.subscribe()
    }

    fn deny(&self, remote: &str) -> ConnectError {
        lock(&self.limiter).failed(remote);
        ConnectError::Denied("credentials rejected".into())
    }

    /// Accept links forever, admitting each and handing out live sessions.
    /// A revoked peer's sessions are closed immediately.
    pub async fn serve(
        self: Arc<Self>,
        acceptor: Arc<dyn crate::LinkAcceptor>,
        sessions: tokio::sync::mpsc::Sender<crate::Session>,
    ) {
        while let Some(link) = acceptor.accept().await {
            let authority = self.clone();
            let sessions = sessions.clone();
            tokio::spawn(async move {
                if let Some(session) = authority.admit_session(link).await {
                    let _ = sessions.send(session).await;
                }
            });
        }
    }

    /// Admit one link and start its session (host role).
    pub async fn admit_session(self: &Arc<Self>, link: crate::SharedLink) -> Option<crate::Session> {
        // Subscribe before admission so a change between confirmation and
        // starting the reader cannot leave an obsolete grant active.
        let mut revocations = self.subscribe_revocations();
        match self.admit(&*link).await {
            Ok(AdmitOutcome::Session(admitted)) => {
                let remote = admitted.principal.endpoint_id.clone();
                let authority = Arc::downgrade(self);
                let session = crate::Session::start(link, crate::SessionRole::Host, admitted.principal, admitted.peer_name);
                let watched = session.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            revoked = revocations.recv() => match revoked {
                                Ok(id) if id == remote => {
                                    // A replacement grant closes the old session too. Tell
                                    // the client to reconnect using the existing pairing.
                                    let paired = authority.upgrade().is_some_and(|host| lock(&host.state).peers.contains_key(&remote));
                                    watched.close(if paired { "permissions changed by the host" } else { "access revoked by the host" });
                                    return;
                                }
                                Ok(_) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    watched.close("permissions need to be refreshed");
                                    return;
                                }
                                Err(_) => return,
                            },
                            _ = watched.closed() => return,
                        }
                    }
                });
                Some(session)
            }
            Ok(AdmitOutcome::PairedOnly(peer)) => {
                tracing::info!(%peer, "paired; waiting for the peer's session link");
                None
            }
            Err(error) => {
                tracing::info!(%error, "link not admitted");
                None
            }
        }
    }

    /// Run the host side of enrollment on a freshly accepted link.
    pub async fn admit(&self, link: &dyn Link) -> Result<AdmitOutcome, ConnectError> {
        let mut exchange = enroll::Exchange::new();
        let result = self.admit_inner(link, &mut exchange).await;
        if let Err(error) = &result {
            let retry_after_ms = match error {
                ConnectError::RateLimited(ms) => Some(*ms),
                _ => None,
            };
            let _ = enroll::send(
                link,
                &Record::Auth(AuthMessage::AuthResult { version: 1, ok: false, server_proof: None, retry_after_ms }),
                &mut exchange,
            )
            .await;
            link.close(1, &error.to_string());
        }
        result
    }

    fn check_limit(&self, remote: &str) -> Result<(), u64> {
        let known = lock(&self.state).peers.get(remote).is_some_and(|peer| peer.grant.validate(now_ms()).is_ok());
        let mut limiter = lock(&self.limiter);
        if known { limiter.check_known(remote) } else { limiter.check(remote) }
    }

    async fn admit_inner(&self, link: &dyn Link, budget: &mut enroll::Exchange) -> Result<AdmitOutcome, ConnectError> {
        let info = link.info().clone();
        if info.initiator || info.remote_id == self.local_id {
            return Err(ConnectError::Denied("invalid link role".into()));
        }
        let remote = endpoint_string(&info.remote_id)?;
        if let Err(ms) = self.check_limit(&remote) {
            return Err(ConnectError::RateLimited(ms));
        }
        if info.protocol == PAIR_ALPN {
            let grant = self.pair(link, &remote, budget).await?;
            match enroll::recv(link, budget).await {
                Ok(Record::Auth(AuthMessage::SessionContinue { .. })) => {}
                Ok(_) => return Err(ConnectError::Denied("unexpected record after pairing".into())),
                Err(_) => return Ok(AdmitOutcome::PairedOnly(remote)),
            }
            let mut admitted = self.session(link, &remote, grant, None, budget).await?;
            admitted.paired_now = true;
            Ok(AdmitOutcome::Session(admitted))
        } else if info.protocol == SESSION_ALPN {
            let record = lock(&self.state).peers.get(&remote).cloned().ok_or(ConnectError::NeedsPairing)?;
            record.grant.validate(now_ms()).map_err(|_| ConnectError::NeedsPairing)?;
            let (every, needs_password) = {
                let state = lock(&self.state);
                (state.password_every_session, state.security.needs_password())
            };
            let server_proof =
                if every && needs_password { Some(self.password_exchange(link, &remote, budget).await?) } else { None };
            Ok(AdmitOutcome::Session(self.session(link, &remote, record.grant, server_proof, budget).await?))
        } else {
            Err(ConnectError::Denied("unsupported protocol".into()))
        }
    }

    async fn pair(&self, link: &dyn Link, remote: &str, budget: &mut enroll::Exchange) -> Result<ClientGrant, ConnectError> {
        let secret = match enroll::recv(link, budget).await? {
            Record::Enrollment(Message { kind: Kind::Redeem, binding: Some(binding), .. }) => {
                <[u8; 32]>::try_from(binding.as_slice()).map_err(|_| ConnectError::Denied("bad redemption".into()))?
            }
            _ => return Err(ConnectError::Denied("expected redemption".into())),
        };
        let now = now_ms();
        let now_inst = Instant::now();
        let key: [u8; 32] = Sha256::digest(secret).into();
        let invitation = {
            let mut invitations = lock(&self.invitations);
            invitations.retain(|_, invitation| invitation.active(now, now_inst));
            invitations.remove(&key)
        };
        let state = self.snapshot();
        let (scopes, via) = match invitation {
            Some(invitation) if state.security == SecurityMode::Invite => (invitation.scopes, "invitation"),
            Some(_) => return Err(self.deny(remote)),
            None => {
                let valid = state.security != SecurityMode::Invite
                    && state
                        .link
                        .as_ref()
                        .is_some_and(|link| link.active(now) && link.bytes().is_ok_and(|bytes| ct_eq32(&bytes, &secret)));
                if !valid {
                    return Err(self.deny(remote));
                }
                (state.scopes.clone(), "link")
            }
        };
        // Single-use invitations stand alone: the operator handed them to one
        // person. Reusable links are guarded by the configured password.
        let server_proof = if via == "link" && state.security.needs_password() {
            Some(self.password_exchange(link, remote, budget).await?)
        } else {
            None
        };
        let approver = lock(&self.approver).clone();
        if let Some(approver) = approver {
            let request = PairingRequest {
                endpoint_id: remote.to_string(),
                transport: link.info().transport,
                path: link.info().path.clone(),
                via,
            };
            if !approver.approve(&request).await {
                return Err(ConnectError::Denied("the host operator declined this device".into()));
            }
        }
        let existing = state.peers.get(remote).cloned();
        let scopes = existing.as_ref().map(|p| p.grant.scopes.clone()).unwrap_or(scopes);
        let original_security = state.security;
        let original_link = state.link.clone();
        let pair_generation = existing.as_ref().and_then(|p| p.generation_floor.checked_add(1)).unwrap_or(1);
        let next_epoch = existing.as_ref().map(|p| p.grant.authorization_epoch.saturating_add(1)).unwrap_or(1);
        let device_id = existing
            .as_ref()
            .map(|p| p.grant.device_id.clone())
            .unwrap_or_else(|| format!("connect-device-{}", b64(&random_bytes::<12>().unwrap_or([0; 12]))));
        let mut grant = ClientGrant::connect_peer(remote, &device_id, &state.owner_key, &scopes, now + state.grant_lifetime_ms());
        grant.authorization_epoch = next_epoch;
        grant.validate(now)?;
        let challenge = self.challenge(remote, &grant, pair_generation, server_proof)?;
        let digest = self.send_challenge(link, challenge, PAIR_ALPN, budget).await?;
        self.await_confirm(link, &digest, budget).await?;
        self.update(|state| {
            if state.peers.get(remote) != existing.as_ref() || state.security != original_security || state.link != original_link
            {
                return Err(ConnectError::Denied("pairing policy changed".into()));
            }
            let preserved_name = state.peers.get(remote).and_then(|p| p.name.clone());
            let paired_at = state.peers.get(remote).map(|p| p.paired_at_ms).unwrap_or(now);
            let floor = state.peers.get(remote).map(|p| p.generation_floor.max(pair_generation)).unwrap_or(pair_generation);
            state.peers.insert(
                remote.to_string(),
                PeerRecord {
                    grant: grant.clone(),
                    generation_floor: floor,
                    name: preserved_name,
                    paired_at_ms: paired_at,
                    last_seen_ms: now,
                },
            );
            Ok(())
        })?;
        lock(&self.limiter).succeeded(remote);
        enroll::send(link, &Record::Enrollment(Message::ready(&digest)), budget).await?;
        Ok(grant)
    }

    async fn password_exchange(
        &self,
        link: &dyn Link,
        remote: &str,
        budget: &mut enroll::Exchange,
    ) -> Result<[u8; 32], ConnectError> {
        let state = self.snapshot();
        let verifier = state.password.clone().ok_or(ConnectError::PasswordRequired)?;
        let salt = verifier.salt_bytes()?;
        let nonce: [u8; 32] = random_bytes()?;
        let mut methods = vec![AuthMethod::Password];
        if state.security.needs_totp() {
            methods.push(AuthMethod::Totp);
        }
        let challenge =
            AuthMessage::AuthChallenge { version: 1, methods, salt: b64(&salt), kdf: verifier.kdf, nonce: b64(&nonce) };
        enroll::send(link, &Record::Auth(challenge), budget).await?;
        let (client_nonce, client_proof, totp) = match enroll::recv(link, budget).await? {
            Record::Auth(AuthMessage::AuthProof { client_nonce, client_proof, totp, .. }) => (client_nonce, client_proof, totp),
            _ => return Err(ConnectError::Denied("expected password proof".into())),
        };
        if let Err(ms) = self.check_limit(remote) {
            return Err(ConnectError::RateLimited(ms));
        }
        let client_nonce = unb64_32(&client_nonce)?;
        let client_proof = unb64_32(&client_proof)?;
        let info = link.info();
        let transcript = password_transcript(
            &info.exporter,
            &info.remote_id,
            &info.local_id,
            &nonce,
            &client_nonce,
            &salt,
            &verifier.kdf,
            &info.protocol,
        );
        let server_proof = match verifier.verify(&transcript, &client_proof) {
            Ok(proof) => proof,
            Err(AuthError::Denied) => return Err(self.deny(remote)),
            Err(other) => return Err(other.into()),
        };
        if state.security.needs_totp() {
            let Some(code) = totp else { return Err(self.deny(remote)) };
            if self.consume_authenticator(&code).is_err() {
                return Err(self.deny(remote));
            }
        }
        Ok(server_proof)
    }

    fn challenge(
        &self,
        remote: &str,
        grant: &ClientGrant,
        generation: u64,
        server_proof: Option<[u8; 32]>,
    ) -> Result<Challenge, ConnectError> {
        let state = self.snapshot();
        let mut capabilities = Map::new();
        capabilities.insert("application".into(), json!("peer"));
        capabilities.insert("product".into(), json!("autoyou-connect"));
        capabilities.insert("host_name".into(), json!(state.name));
        capabilities.insert("owner".into(), json!(state.owner_key));
        capabilities.insert("device_id".into(), json!(grant.device_id));
        capabilities.insert("security".into(), json!(state.security.as_str()));
        capabilities.insert("space".into(), json!(state.space));
        if let Some(route) = lock(&self.route).clone() {
            capabilities.insert("route".into(), json!(route));
        }
        capabilities.insert("services".into(), Value::Array(state.services.keys().take(32).map(|s| json!(s)).collect()));
        if let Some(proof) = server_proof {
            capabilities.insert("server_proof".into(), json!(b64(&proof)));
        }
        Ok(Challenge {
            initiator_endpoint: remote.to_string(),
            acceptor_endpoint: self.local_text.clone(),
            nonce: random_bytes::<32>()?.to_vec(),
            generation,
            authorization_epoch: grant.authorization_epoch,
            expires_at_ms: grant.expires_at_ms,
            scopes: grant.scopes.clone(),
            capabilities,
        })
    }

    async fn send_challenge(
        &self,
        link: &dyn Link,
        challenge: Challenge,
        alpn: &[u8],
        budget: &mut enroll::Exchange,
    ) -> Result<[u8; 32], ConnectError> {
        let info = link.info();
        let digest = challenge.binding_for_alpn(&info.exporter, &info.remote_id, &self.local_id, alpn)?;
        enroll::send(link, &Record::Enrollment(Message::challenge(challenge)), budget).await?;
        Ok(digest)
    }

    async fn await_confirm(&self, link: &dyn Link, digest: &[u8; 32], budget: &mut enroll::Exchange) -> Result<(), ConnectError> {
        match enroll::recv(link, budget).await? {
            Record::Enrollment(Message { kind: Kind::Confirm, binding: Some(binding), .. }) if proof_eq(&binding, digest) => {
                Ok(())
            }
            _ => Err(ConnectError::Denied("enrollment confirmation mismatch".into())),
        }
    }

    async fn session(
        &self,
        link: &dyn Link,
        remote: &str,
        grant: ClientGrant,
        server_proof: Option<[u8; 32]>,
        budget: &mut enroll::Exchange,
    ) -> Result<Admitted, ConnectError> {
        // Persist the new generation before offering it, so a crash can never
        // let an old generation be reused.
        let generation = self.update(|state| {
            let peer = state.peers.get_mut(remote).ok_or(ConnectError::NeedsPairing)?;
            peer.generation_floor = peer.generation_floor.checked_add(1).ok_or(ConnectError::NeedsPairing)?;
            Ok(peer.generation_floor)
        })?;
        let challenge = self.challenge(remote, &grant, generation, server_proof)?;
        let digest = self.send_challenge(link, challenge, SESSION_ALPN, budget).await?;
        self.await_confirm(link, &digest, budget).await?;
        enroll::send(link, &Record::Enrollment(Message::ready(&digest)), budget).await?;
        let now = now_ms();
        let name = self.update(|state| {
            let peer = state.peers.get_mut(remote).ok_or(ConnectError::NeedsPairing)?;
            if peer.grant != grant {
                return Err(ConnectError::Denied("permissions changed during admission".into()));
            }
            peer.last_seen_ms = now;
            Ok(peer.name.clone())
        })?;
        let principal: Principal = grant.principal(generation);
        Ok(Admitted { principal: principal.try_into()?, generation, paired_now: false, peer_name: name })
    }
}
