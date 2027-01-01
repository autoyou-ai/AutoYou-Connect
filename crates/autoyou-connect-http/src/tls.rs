// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! TLS towards an HTTPS upstream. Public names are verified against the
//! Mozilla roots. Loopback upstreams (`localhost`, `127.0.0.0/8`, `::1`) are
//! development servers with self-signed certificates, on the same machine
//! as the host, so their certificate is not checked.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn is_loopback(name: &str) -> bool {
    name.eq_ignore_ascii_case("localhost")
        || name.to_ascii_lowercase().ends_with(".localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[derive(Debug)]
struct LoopbackOnly(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for LoopbackOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub async fn connect(tcp: TcpStream, name: &str) -> std::io::Result<TlsStream<TcpStream>> {
    let provider = autoyou_connect_tls::provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?;
    let peer_loopback = tcp.peer_addr().is_ok_and(|addr| addr.ip().is_loopback());
    let mut config = if is_loopback(name) && peer_loopback {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(LoopbackOnly(provider))).with_no_client_auth()
    } else {
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = ServerName::try_from(name.to_string()).map_err(std::io::Error::other)?;
    TlsConnector::from(Arc::new(config)).connect(server_name, tcp).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_loopback_names_skip_verification() {
        for name in ["localhost", "app.localhost", "127.0.0.1", "::1"] {
            assert!(super::is_loopback(name), "{name}");
        }
        for name in ["example.com", "192.168.1.10", "10.0.0.2", "localhost.example.com"] {
            assert!(!super::is_loopback(name), "{name}");
        }
    }
}
