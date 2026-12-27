//! Native OAuth completion is observable without changing any live app state.

use autoyou_connect_app::pairing_manager::PairingManager;
use autoyou_connect_pairing::http_client::http_request;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

async fn mock_cloud(exchange_ok: bool, register_ok: bool) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |request: Request<Incoming>| async move {
                    let path = request.uri().path().to_string();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let (status, reply) = match path.as_str() {
                        "/v1/auth/oauth/providers" => (
                            StatusCode::OK,
                            json!({"providers": [
                                {"provider": "google", "enabled": true}, {"provider": "github", "enabled": true},
                                {"provider": "apple", "enabled": true}
                            ]}),
                        ),
                        "/v1/auth/native/session" => {
                            let body: Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(body["auth_code"], "synthetic-auth-code");
                            assert!(!body["code_verifier"].as_str().unwrap().is_empty());
                            if exchange_ok {
                                (StatusCode::OK, json!({"auth_token": "synthetic-session", "email": "sam@example.com"}))
                            } else {
                                (StatusCode::UNAUTHORIZED, json!({"error": "synthetic refusal"}))
                            }
                        }
                        "/v1/devices/client/register" if register_ok => (StatusCode::OK, json!({"device_id": "cli123456789012"})),
                        "/v1/devices/client/register" => {
                            (StatusCode::SERVICE_UNAVAILABLE, json!({"error": "synthetic registration failure"}))
                        }
                        "/v1/auth/logout" => (StatusCode::OK, json!({"ok": true})),
                        _ => (StatusCode::NOT_FOUND, json!({"error": "synthetic unknown path"})),
                    };
                    Ok::<_, Infallible>(
                        Response::builder().status(status).body(Full::new(Bytes::from(reply.to_string()))).unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), svc).await;
            });
        }
    });
    (base, task)
}

fn manager() -> Arc<PairingManager> {
    let root = std::env::var_os("AUTOYOU_TEST_ROOT").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = root.join(format!("ayc-cloud-signin-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    PairingManager::new(dir, "Synthetic computer".into(), "synthetic-host".into(), "synthetic-key".into(), vec![], true).0
}

async fn callback(start: &Value, query: &str) -> String {
    http_request(
        Method::GET,
        &format!("{}&{query}", start["callback_url"].as_str().unwrap()),
        &[],
        Bytes::new(),
        Duration::from_secs(3),
        false,
    )
    .await
    .unwrap()
    .text()
}

async fn completed(manager: &PairingManager) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = manager.status().await;
            if status["cloud_pair"]["login_pending"] == false {
                return status["cloud_pair"].clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("synthetic sign-in did not finish")
}

#[tokio::test]
async fn cloud_signin_reports_pending_then_registered_session() {
    let (base, server) = mock_cloud(true, true).await;
    let manager = manager();
    let start = manager.cloud_oauth_start("github", Some(&base), "Synthetic computer".into()).await.unwrap();
    assert_eq!(manager.status().await["cloud_pair"]["login_pending"], true);
    assert!(manager.cloud_oauth_start("google", None, "Synthetic computer".into()).await.is_err());
    assert!(callback(&start, "auth_code=synthetic-auth-code").await.contains("Sign-in received"));
    let status = completed(&manager).await;
    assert_eq!(status["signed_in"], true);
    assert_eq!(status["client_device_id"], "cli123456789012");
    assert!(status["login_error"].is_null());
    server.abort();
}

#[tokio::test]
async fn cloud_signin_exposes_exchange_and_registration_failures() {
    for (exchange_ok, register_ok) in [(false, true), (true, false)] {
        let (base, server) = mock_cloud(exchange_ok, register_ok).await;
        let manager = manager();
        let start = manager.cloud_oauth_start("github", Some(&base), "Synthetic computer".into()).await.unwrap();
        callback(&start, "auth_code=synthetic-auth-code").await;
        let status = completed(&manager).await;
        assert_eq!(status["signed_in"], exchange_ok);
        assert!(status["client_device_id"].is_null());
        assert!(!status["login_error"].as_str().unwrap().is_empty());
        server.abort();
    }
}

#[tokio::test]
async fn cloud_signin_exposes_provider_cancellation_and_can_retry() {
    let (base, server) = mock_cloud(true, true).await;
    let manager = manager();
    let start = manager.cloud_oauth_start("github", Some(&base), "Synthetic computer".into()).await.unwrap();
    callback(&start, "auth_error=Sign-in+cancelled.").await;
    let status = completed(&manager).await;
    assert_eq!(status["signed_in"], false);
    assert!(status["login_error"].is_string());
    manager.cloud_oauth_start("github", None, "Synthetic computer".into()).await.unwrap();
    assert_eq!(manager.status().await["cloud_pair"]["login_pending"], true);
    manager.cloud_logout().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn cloud_logout_cancels_pending_signin() {
    let (base, server) = mock_cloud(true, true).await;
    let manager = manager();
    let start = manager.cloud_oauth_start("github", Some(&base), "Synthetic computer".into()).await.unwrap();
    manager.cloud_logout().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        http_request(Method::GET, start["callback_url"].as_str().unwrap(), &[], Bytes::new(), Duration::from_secs(1), false)
            .await
            .is_err()
    );
    let status = completed(&manager).await;
    assert_eq!(status["signed_in"], false);
    assert_eq!(status["login_pending"], false);
    assert!(status["login_error"].is_null());
    server.abort();
}
