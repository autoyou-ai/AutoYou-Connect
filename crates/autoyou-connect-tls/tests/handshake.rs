// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Full in-memory TLS handshakes between the hybrid provider and plain `ring`
//! peers, checking the negotiated group and that no HelloRetryRequest is used.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SupportedProtocolVersion,
};

const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

fn plain() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct Pki {
    roots: RootCertStore,
    server: (rustls::pki_types::CertificateDer<'static>, Vec<u8>),
}

fn pki() -> Pki {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed certificate");
    let mut roots = RootCertStore::empty();
    roots.add(issued.cert.der().clone()).expect("trust the test certificate");
    Pki { roots, server: (issued.cert.der().clone(), issued.signing_key.serialize_der()) }
}

fn client(pki: &Pki, provider: Arc<CryptoProvider>, versions: &[&'static SupportedProtocolVersion]) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("client versions")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth(),
    )
}

fn server(pki: &Pki, provider: Arc<CryptoProvider>, versions: &[&'static SupportedProtocolVersion]) -> Arc<ServerConfig> {
    let (cert, key) = pki.server.clone();
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
            .expect("server certificate"),
    )
}

fn transfer(from: &mut Connection, to: &mut Connection) {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).expect("write records");
    }
    let mut pending = wire.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).expect("read records");
        to.process_new_packets().expect("handshake progresses");
    }
}

fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> (Connection, Connection) {
    let name = ServerName::try_from("localhost").expect("server name");
    let mut client = Connection::Client(ClientConnection::new(client, name).expect("client connection"));
    let mut server = Connection::Server(ServerConnection::new(server).expect("server connection"));
    for _ in 0..8 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking(), "handshake did not finish");
    let mut client_key = [0u8; 32];
    let mut server_key = [0u8; 32];
    client.export_keying_material(&mut client_key, b"autoyou test", None).expect("client exporter");
    server.export_keying_material(&mut server_key, b"autoyou test", None).expect("server exporter");
    assert_eq!(client_key, server_key, "both sides derived the same session keys");
    (client, server)
}

fn negotiated(conn: &Connection) -> (NamedGroup, ProtocolVersion, HandshakeKind) {
    (
        conn.negotiated_key_exchange_group().expect("group").name(),
        conn.protocol_version().expect("version"),
        conn.handshake_kind().expect("handshake kind"),
    )
}

#[test]
fn connect_peers_agree_on_the_hybrid_in_one_round_trip() {
    let pki = pki();
    let (client, server) =
        handshake(client(&pki, autoyou_connect_tls::provider(), TLS13), server(&pki, autoyou_connect_tls::provider(), TLS13));
    let expected = (NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3, HandshakeKind::Full);
    assert_eq!(negotiated(&client), expected);
    assert_eq!(negotiated(&server), expected);
}

#[test]
fn hybrid_client_falls_back_to_x25519_with_a_classical_server() {
    let pki = pki();
    let (client, server) = handshake(client(&pki, autoyou_connect_tls::provider(), TLS13), server(&pki, plain(), TLS13));
    let expected = (NamedGroup::X25519, ProtocolVersion::TLSv1_3, HandshakeKind::Full);
    assert_eq!(negotiated(&client), expected);
    assert_eq!(negotiated(&server), expected);
}

#[test]
fn hybrid_server_accepts_a_classical_client() {
    let pki = pki();
    let (client, server) = handshake(client(&pki, plain(), TLS13), server(&pki, autoyou_connect_tls::provider(), TLS13));
    let expected = (NamedGroup::X25519, ProtocolVersion::TLSv1_3, HandshakeKind::Full);
    assert_eq!(negotiated(&client), expected);
    assert_eq!(negotiated(&server), expected);
}

#[test]
fn tls12_servers_still_work_with_classical_groups() {
    let pki = pki();
    let (client, server) = handshake(client(&pki, autoyou_connect_tls::provider(), BOTH), server(&pki, plain(), TLS12));
    assert_eq!(negotiated(&client).0, NamedGroup::X25519);
    assert_eq!(negotiated(&client).1, ProtocolVersion::TLSv1_2);
    assert_eq!(negotiated(&server).0, NamedGroup::X25519);
}

#[test]
fn hybrid_server_still_serves_tls12_clients() {
    let pki = pki();
    let (client, _server) = handshake(client(&pki, plain(), TLS12), server(&pki, autoyou_connect_tls::provider(), BOTH));
    assert_eq!(negotiated(&client).0, NamedGroup::X25519);
    assert_eq!(negotiated(&client).1, ProtocolVersion::TLSv1_2);
}
