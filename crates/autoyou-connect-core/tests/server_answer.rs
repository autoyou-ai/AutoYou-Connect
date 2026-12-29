// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exercise the native server's enrollment boundary, beyond Connect-to-Connect tests.
use autoyou_connect_core::{
    ClientRegistry, ConnectError, Credentials, Delivery, JoinOutcome, Link, LinkAcceptor, Session,
    auth::{
        random_bytes,
        store::{HostProtocol, StateDir},
    },
    link::{MemoryAcceptor, MemoryNetwork},
    wire::{
        Frame, Lane, PAIR_ALPN, ROOM_PAIR_ALPN, ROOM_SESSION_ALPN, SESSION_ALPN,
        auth::b64,
        endpoint_string,
        enrollment::{Challenge, Kind, Message, Record},
        grant::{ClientGrant, PairingAnswer},
        identity::public_key,
        now_ms,
    },
};
use serde_json::{Map, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};

async fn send_record(link: &dyn Link, record: Record) {
    link.send(Frame::new(Lane::Enrollment, 0, 0, 0, record.to_vec().unwrap()), Delivery::Reliable).await.unwrap();
}
async fn receive_record(link: &dyn Link, sequence: u64) -> Record {
    let frame = tokio::time::timeout(Duration::from_secs(5), link.recv()).await.unwrap().unwrap();
    assert_eq!((frame.lane, frame.generation, frame.stream_id, frame.sequence), (Lane::Enrollment, 0, 0, sequence));
    Record::parse(&frame.payload).unwrap()
}

struct TestRoot(PathBuf);
impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    root: TestRoot,
    registry: ClientRegistry,
    network: Arc<MemoryNetwork>,
    acceptor: MemoryAcceptor,
    answer: PairingAnswer,
}
impl Fixture {
    fn new() -> Self {
        let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let root = TestRoot(base.join(format!("ayc-server-answer-{}", b64(&random_bytes::<12>().unwrap()))));
        let host_id = public_key(&[71; 32]);
        let local_id = public_key(&[72; 32]);
        let local_text = endpoint_string(&local_id).unwrap();
        let network = MemoryNetwork::new();
        let (acceptor, route) = network.listen(host_id);
        let registry = ClientRegistry::open(StateDir::open(&root.0).unwrap(), local_id).unwrap();
        let mut grant =
            ClientGrant::connect_peer(&local_text, "synthetic-device", "synthetic-owner", &["chat".into()], now_ms() + 60_000);
        grant.origin_transport = "local".into();
        grant.origin_sender_id = "synthetic-installation".into();
        grant.pairing_mode = "local_pair".into();
        grant.authorization_epoch = 7;
        grant.owner_key = "local:synthetic-installation".into();
        grant.canonical_user_id = "user::local:synthetic-installation".into();
        grant.conversation_key = "session::local:synthetic-installation".into();
        let answer = PairingAnswer {
            version: 1,
            endpoint_id: endpoint_string(&host_id).unwrap(),
            ticket: route,
            redemption: format!("{}=", b64(&[73; 32])),
            redemption_expires_in_seconds: 60,
            grant,
            capabilities: Map::new(),
        };
        Self { root, registry, network, acceptor, answer }
    }
    fn challenge(&self, generation: u64) -> Challenge {
        let mut capabilities = self.answer.capabilities.clone();
        capabilities.insert("device_id".into(), self.answer.grant.device_id.clone().into());
        Challenge {
            initiator_endpoint: self.answer.grant.endpoint_id.clone(),
            acceptor_endpoint: self.answer.endpoint_id.clone(),
            nonce: vec![74; 32],
            generation,
            authorization_epoch: self.answer.grant.authorization_epoch,
            expires_at_ms: self.answer.grant.expires_at_ms,
            scopes: self.answer.grant.scopes.clone(),
            capabilities,
        }
    }
    async fn pair(&self) -> Result<JoinOutcome, ConnectError> {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.registry
                .join_answer(&self.network.connector(public_key(&[72; 32])), &serde_json::to_string(&self.answer).unwrap()),
        )
        .await
        .unwrap()
    }
    async fn offer(&self, challenge: Challenge, alpn: &[u8], pairing: bool) -> (Arc<dyn Link>, [u8; 32]) {
        let link = self.acceptor.accept().await.unwrap();
        assert_eq!(link.info().protocol, alpn);
        if pairing {
            assert!(matches!(receive_record(&*link, 0).await,
                Record::Enrollment(Message { kind: Kind::Redeem, binding: Some(ref value), .. }) if value.as_slice() == [73; 32]));
        }
        let proof =
            challenge.binding_for_alpn(&link.info().exporter, &link.info().remote_id, &link.info().local_id, alpn).unwrap();
        send_record(&*link, Record::Enrollment(Message::challenge(challenge))).await;
        (link, proof)
    }
    async fn ready(&self, challenge: Challenge, alpn: &[u8], pairing: bool) -> Arc<dyn Link> {
        let (link, proof) = self.offer(challenge, alpn, pairing).await;
        assert!(matches!(receive_record(&*link, u64::from(pairing)).await,
            Record::Enrollment(Message { kind: Kind::Confirm, binding: Some(ref value), .. }) if value.as_slice() == proof));
        send_record(&*link, Record::Enrollment(Message::ready(&proof))).await;
        if pairing {
            link.close(0, "paired");
        }
        link
    }
    async fn enroll(&self, alpn: &[u8]) {
        let (result, _) = tokio::join!(self.pair(), self.ready(self.challenge(1), alpn, true));
        assert!(matches!(result, Ok(JoinOutcome::Paired(_))), "completed native pairing failed: {:?}", result.err());
    }
    fn reopened(&self) -> ClientRegistry {
        ClientRegistry::open(StateDir::open(&self.root.0).unwrap(), public_key(&[72; 32])).unwrap()
    }
    async fn reconnect(&self, registry: &ClientRegistry) -> Result<Session, ConnectError> {
        tokio::time::timeout(
            Duration::from_secs(5),
            registry.reconnect(&self.network.connector(public_key(&[72; 32])), &self.answer.endpoint_id, &Credentials::none()),
        )
        .await
        .unwrap()
        .map(|(session, _)| session)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn server_ready_finishes_pairing_without_sending_connect_session_continue() {
    let fixture = Fixture::new();
    fixture.enroll(PAIR_ALPN).await;
    let hosts = fixture.reopened().hosts();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].0, fixture.answer.endpoint_id);
    assert_eq!(hosts[0].1.endpoint_ticket, fixture.answer.ticket);
    assert_eq!(hosts[0].1.protocol, HostProtocol::AutoYouServer);
    assert_eq!(hosts[0].1.generation_floor, 0, "pairing does not admit an application session");
    let mut expected = fixture.answer.grant.clone();
    expected.endpoint_id = fixture.answer.endpoint_id.clone();
    assert_eq!(hosts[0].1.grant, expected, "persist the approved identity, epoch and scopes exactly");
}

#[tokio::test(flavor = "multi_thread")]
async fn native_pairing_rejects_changes_to_approved_authority() {
    for change in
        ["epoch", "expiry_extension", "expiry_shortening", "scope_extension", "scope_loss", "capability", "device", "generation"]
    {
        let fixture = Fixture::new();
        let mut challenge = fixture.challenge(1);
        match change {
            "epoch" => challenge.authorization_epoch += 1,
            "expiry_extension" => challenge.expires_at_ms += 1,
            "expiry_shortening" => challenge.expires_at_ms -= 1,
            "scope_extension" => challenge.scopes.push("files".into()),
            "scope_loss" => challenge.scopes.clear(),
            "capability" => {
                challenge.capabilities.insert("unexpected".into(), true.into());
            }
            "device" => {
                challenge.capabilities.insert("device_id".into(), "other-synthetic-device".into());
            }
            "generation" => challenge.generation = 2,
            _ => unreachable!(),
        }
        let server = async {
            let (link, _) = fixture.offer(challenge, PAIR_ALPN, true).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(5), link.recv()).await.unwrap().is_err(),
                "no confirmation is sent for changed authority: {change}"
            );
        };
        let (result, _) = tokio::join!(fixture.pair(), server);
        assert!(matches!(result, Err(ConnectError::Denied(_))), "{change}: {:?}", result.err());
        assert!(fixture.registry.hosts().is_empty(), "{change}");
        assert!(fixture.reopened().hosts().is_empty(), "{change}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_peer_answer_retains_its_approved_scope_and_identity() {
    let mut fixture = Fixture::new();
    fixture.answer.grant.origin_transport = "peer".into();
    fixture.answer.grant.scopes = vec!["peer".into(), "chat".into()];
    fixture.answer.redemption_expires_in_seconds = 600;
    fixture.enroll(PAIR_ALPN).await;
    let known = fixture.reopened().hosts().pop().unwrap().1;
    assert_eq!(known.grant.origin_transport, "peer");
    assert_eq!(known.grant.authorization_epoch, 7);
    assert_eq!(known.grant.scopes, fixture.answer.grant.scopes);
    assert_eq!(known.grant.canonical_user_id, fixture.answer.grant.canonical_user_id);
}

#[tokio::test(flavor = "multi_thread")]
async fn native_reconnect_preserves_identity_after_reload_and_advances_generation() {
    let fixture = Fixture::new();
    fixture.enroll(PAIR_ALPN).await;
    let reloaded = fixture.reopened();
    let mut challenge = fixture.challenge(1);
    challenge.expires_at_ms -= 1; // A session may narrow the approved lifetime.
    let (result, link) = tokio::join!(fixture.reconnect(&reloaded), fixture.ready(challenge.clone(), SESSION_ALPN, false));
    let session = result.unwrap();
    assert_eq!(session.generation(), 1);
    let known = fixture.reopened().hosts().pop().unwrap().1;
    let mut expected = fixture.answer.grant.clone();
    expected.endpoint_id = fixture.answer.endpoint_id.clone();
    assert_eq!(known.grant, expected, "a session's narrower lifetime does not replace its original approval");
    assert_eq!(known.generation_floor, 1);
    assert_eq!(known.protocol, HostProtocol::AutoYouServer);
    session.close("test complete");
    link.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn re_pairing_preserves_the_last_admitted_generation() {
    let fixture = Fixture::new();
    fixture.enroll(PAIR_ALPN).await;
    let (session, link) =
        tokio::join!(fixture.reconnect(&fixture.registry), fixture.ready(fixture.challenge(1), SESSION_ALPN, false));
    session.unwrap().close("test complete");
    link.close(0, "test complete");
    fixture.enroll(PAIR_ALPN).await;
    assert_eq!(fixture.reopened().hosts()[0].1.generation_floor, 1);
    let (session, link) =
        tokio::join!(fixture.reconnect(&fixture.registry), fixture.ready(fixture.challenge(2), SESSION_ALPN, false));
    assert_eq!(session.as_ref().unwrap().generation(), 2);
    session.unwrap().close("test complete");
    link.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_ready_cannot_overwrite_a_newer_admitted_generation() {
    let fixture = Fixture::new();
    fixture.enroll(PAIR_ALPN).await;
    let start_newer = tokio::sync::Notify::new();
    let newer_saved = tokio::sync::Notify::new();
    let later = async {
        start_newer.notified().await;
        let result = fixture.reconnect(&fixture.registry).await;
        assert_eq!(result.as_ref().unwrap().generation(), 2);
        newer_saved.notify_one();
        result
    };
    let server = async {
        let (older, older_proof) = fixture.offer(fixture.challenge(1), SESSION_ALPN, false).await;
        assert!(matches!(receive_record(&*older, 0).await, Record::Enrollment(Message { kind: Kind::Confirm, .. })));
        start_newer.notify_one();
        let newer = fixture.ready(fixture.challenge(2), SESSION_ALPN, false).await;
        newer_saved.notified().await;
        send_record(&*older, Record::Enrollment(Message::ready(&older_proof))).await;
        newer
    };
    let (older, newer, link) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(fixture.reconnect(&fixture.registry), later, server)
    })
    .await
    .unwrap();
    assert!(matches!(older, Err(ConnectError::Denied(_))));
    assert_eq!(fixture.reopened().hosts()[0].1.generation_floor, 2);
    newer.unwrap().close("test complete");
    link.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn native_reconnect_rejects_expansion_and_replay_without_changing_saved_state() {
    for change in ["epoch", "expiry", "scope", "generation"] {
        let fixture = Fixture::new();
        fixture.enroll(PAIR_ALPN).await;
        let reloaded = fixture.reopened();
        let (session, link) =
            tokio::join!(fixture.reconnect(&reloaded), fixture.ready(fixture.challenge(1), SESSION_ALPN, false));
        session.unwrap().close("first session complete");
        link.close(0, "first session complete");
        let before = reloaded.hosts();
        let mut challenge = fixture.challenge(2);
        match change {
            "epoch" => challenge.authorization_epoch += 1,
            "expiry" => challenge.expires_at_ms += 1,
            "scope" => challenge.scopes.push("files".into()),
            "generation" => challenge.generation = 1,
            _ => unreachable!(),
        }
        let server = async {
            let (link, _) = fixture.offer(challenge, SESSION_ALPN, false).await;
            assert!(tokio::time::timeout(Duration::from_secs(5), link.recv()).await.unwrap().is_err(), "{change}");
        };
        let (result, _) = tokio::join!(fixture.reconnect(&reloaded), server);
        assert!(matches!(result, Err(ConnectError::Denied(_))), "{change}: {:?}", result.err());
        assert_eq!(reloaded.hosts(), before);
        assert_eq!(fixture.reopened().hosts(), before);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn room_pairing_and_reconnect_use_the_native_room_protocols() {
    let mut fixture = Fixture::new();
    fixture.answer.grant.origin_transport = "room".into();
    fixture.answer.grant.pairing_mode = "room-v4".into();
    fixture.answer.grant.scopes = vec!["room".into(), "chat".into()];
    fixture.answer.capabilities.insert("application".into(), Value::String("room".into()));
    fixture.enroll(ROOM_PAIR_ALPN).await;
    let reloaded = fixture.reopened();
    let (result, link) =
        tokio::join!(fixture.reconnect(&reloaded), fixture.ready(fixture.challenge(1), ROOM_SESSION_ALPN, false));
    let session = result.unwrap();
    assert_eq!(session.generation(), 1);
    assert_eq!(fixture.reopened().hosts()[0].1.grant.origin_transport, "room");
    session.close("test complete");
    link.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn native_pairing_times_out_without_ready_and_closes_the_link() {
    let mut fixture = Fixture::new();
    fixture.answer.redemption_expires_in_seconds = 1;
    let server = async {
        let (link, _) = fixture.offer(fixture.challenge(1), PAIR_ALPN, true).await;
        assert!(matches!(receive_record(&*link, 1).await, Record::Enrollment(Message { kind: Kind::Confirm, .. })));
        tokio::time::timeout(Duration::from_secs(3), link.closed()).await.unwrap();
    };
    let (result, _) = tokio::join!(fixture.pair(), server);
    assert!(matches!(result, Err(ConnectError::Timeout)));
    assert!(fixture.registry.hosts().is_empty());
    assert!(fixture.reopened().hosts().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_persistence_does_not_publish_a_paired_host_in_memory() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.root.0.join("client.json")).unwrap();
    let (result, _) = tokio::join!(fixture.pair(), fixture.ready(fixture.challenge(1), PAIR_ALPN, true));
    assert!(matches!(result, Err(ConnectError::Storage(_))));
    assert!(fixture.registry.hosts().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_native_approvals_are_rejected_before_dialing() {
    for change in ["secret", "capability_bytes", "reserved_capability", "peer_scope", "peer_ownership", "room_policy"] {
        let mut fixture = Fixture::new();
        match change {
            "secret" => fixture.answer.redemption = "!".repeat(44),
            "capability_bytes" => {
                fixture.answer.capabilities.insert("synthetic".into(), "a".repeat(8192).into());
            }
            "reserved_capability" => {
                fixture.answer.capabilities.insert("_grant".into(), true.into());
            }
            "peer_scope" => {
                fixture.answer.grant.origin_transport = "peer".into();
                fixture.answer.grant.scopes = vec!["peer".into(), "control".into()];
            }
            "peer_ownership" => {
                fixture.answer.grant.origin_transport = "peer".into();
                fixture.answer.grant.scopes = vec!["peer".into()];
                fixture.answer.grant.device_ownership = "own".into();
            }
            "room_policy" => {
                fixture.answer.grant.origin_transport = "room".into();
                fixture.answer.grant.scopes = vec!["room".into(), "chat".into()];
            }
            _ => unreachable!(),
        }
        assert!(matches!(fixture.pair().await, Err(ConnectError::Protocol(_))), "{change}");
        assert!(tokio::time::timeout(Duration::from_millis(10), fixture.acceptor.accept()).await.is_err(), "{change}");
        assert!(fixture.registry.hosts().is_empty(), "{change}");
    }
}
