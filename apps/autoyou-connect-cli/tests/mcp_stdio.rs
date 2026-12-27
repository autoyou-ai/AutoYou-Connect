// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Real subprocess protocol and loopback sharing, with isolated synthetic state.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

struct Client {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<String>,
    root: PathBuf,
    next: u64,
}
impl Client {
    fn start(label: &str) -> Self {
        let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let root = base.join(format!("ayc-mcp-{label}-{}-{}", std::process::id(), autoyou_connect::wire::now_ms()));
        std::fs::create_dir_all(&root).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_autoyou-connect"))
            .args(["mcp", "--network", "loopback"])
            .env("AUTOYOU_TEST_ROOT", &root)
            .env("COMPUTERNAME", "SyntheticDevice")
            .env("HOSTNAME", "synthetic-device")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut client = Self { child, input: Some(input), output, root, next: 1 };
        let init = client.request("initialize", json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "synthetic-test", "version": "1"}}));
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
        writeln!(client.input.as_mut().unwrap(), "{}", json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).unwrap();
        client
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        writeln!(self.input.as_mut().unwrap(), "{}", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
        let response: Value = serde_json::from_str(
            &self.output.recv_timeout(Duration::from_secs(40)).unwrap_or_else(|e| panic!("MCP {method} {params}: {e}")),
        )
        .unwrap();
        assert_eq!(response["id"], id);
        response
    }
    fn call(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        assert!(response.get("error").is_none(), "{response}");
        assert_ne!(response["result"]["isError"], true, "{response}");
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn harnesses_share_a_real_localhost_app_and_exchange_approved_chat() {
    let app = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = app.local_addr().unwrap();
    let app_thread = std::thread::spawn(move || {
        let (mut socket, _) = app.accept().unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut request = [0; 4096];
        let n = socket.read(&mut request).unwrap();
        assert!(String::from_utf8_lossy(&request[..n]).starts_with("GET /demo"));
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nsynthetic game").unwrap();
    });
    let mut host = Client::start("host");
    assert_eq!(host.request("tools/list", json!({}))["result"]["tools"].as_array().unwrap().len(), 9);
    let rejected = host.request(
        "tools/call",
        json!({"name": "connect_share_app", "arguments": {"name": "bad", "target": "http://192.0.2.1:80"}}),
    );
    assert_eq!(rejected["result"]["isError"], true);
    host.call("connect_share_app", json!({"name": "game", "target": format!("http://{address}")}));
    let host_id = host.call("connect_status", json!({}))["me"]["id"].as_str().unwrap().to_string();
    let link = host.call("connect_create_invite", json!({}))["link"].as_str().unwrap().to_string();
    let mut peer = Client::start("peer");
    peer.call("connect_join", json!({"link": link}));
    let local = peer.call("connect_open_app", json!({"conversation": host_id, "app": "game"}));
    let authority = local["url"].as_str().unwrap().strip_prefix("http://").unwrap().trim_end_matches('/');
    let mut browser = TcpStream::connect(authority).unwrap();
    browser.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    browser.write_all(b"GET /demo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    browser.read_to_string(&mut response).unwrap();
    assert!(response.ends_with("synthetic game"));
    app_thread.join().unwrap();
    peer.call("connect_send_message", json!({"conversation": host_id, "text": "Synthetic approved message"}));
    let peer_id = peer.call("connect_status", json!({}))["me"]["id"].as_str().unwrap().to_string();
    let mut found = false;
    for _ in 0..20 {
        let messages = host.call("connect_read_messages", json!({"conversation": peer_id}));
        if messages.to_string().contains("Synthetic approved message") {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(found, "chat reaches the other MCP process");
    peer.call("connect_disconnect", json!({"id": host_id}));
    assert_eq!(peer.call("connect_status", json!({}))["hosts"][0]["status"], "paused");
    assert!(host.root.join("connect-mcp/identity.key").exists());
}

#[test]
fn profile_rejects_a_second_writer_and_eof_exits_cleanly() {
    let mut client = Client::start("locking");
    let duplicate = Command::new(env!("CARGO_BIN_EXE_autoyou-connect"))
        .args(["mcp", "--network", "loopback"])
        .env("AUTOYOU_TEST_ROOT", &client.root)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already running"));
    client.call("connect_status", json!({}));
    drop(client.input.take());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = client.child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(std::time::Instant::now() < deadline, "MCP process should exit on stdin EOF");
        std::thread::sleep(Duration::from_millis(25));
    }
}
