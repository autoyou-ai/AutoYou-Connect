// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Find web apps already running on this computer so sharing one is a click.
//! Only loopback ports are probed.

use serde::Serialize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Ports common dev servers and self-hosted tools listen on.
const PORTS: &[u16] = &[
    80, 1313, 3000, 3001, 3002, 4000, 4200, 4321, 5000, 5001, 5173, 5174, 6006, 7860, 8000, 8001, 8008, 8080, 8081, 8088, 8443,
    8501, 8888, 9000, 9090,
];

#[derive(Debug, Clone, Serialize)]
pub struct DetectedApp {
    pub port: u16,
    pub target: String,
    pub title: Option<String>,
    pub https: bool,
}

/// Probe the common ports, skipping `exclude` (our own listeners).
pub async fn detect(exclude: &[u16]) -> Vec<DetectedApp> {
    let probes = PORTS.iter().copied().filter(|port| !exclude.contains(port)).map(|port| async move { probe(port).await });
    let mut found: Vec<DetectedApp> = futures_util::future::join_all(probes).await.into_iter().flatten().collect();
    found.sort_by_key(|app| app.port);
    found
}

async fn probe(port: u16) -> Option<DetectedApp> {
    let mut stream =
        tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(("127.0.0.1", port))).await.ok()?.ok()?;
    let request = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nAccept: text/html\r\n\r\n");
    let mut reply = Vec::new();
    let read = async {
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut buffer = [0u8; 8192];
        while reply.len() < 64 * 1024 {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => reply.extend_from_slice(&buffer[..n]),
            }
        }
        Some(())
    };
    let _ = tokio::time::timeout(Duration::from_millis(900), read).await;
    let text = String::from_utf8_lossy(&reply);
    let https = reply.first() == Some(&0x15) || reply.first() == Some(&0x16);
    if !https && !text.starts_with("HTTP/") {
        // Something listens but does not speak HTTP: still shareable as TCP.
        return Some(DetectedApp { port, target: format!("tcp://127.0.0.1:{port}"), title: None, https: false });
    }
    let title = title(&text);
    let target = if https { format!("https://localhost:{port}") } else { format!("http://127.0.0.1:{port}") };
    Some(DetectedApp { port, target, title, https })
}

fn title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open = lower[start..].find('>')? + start + 1;
    let close = lower[open..].find("</title>")? + open;
    let raw = html[open..close].trim();
    let clean: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!clean.is_empty()).then(|| clean.chars().take(80).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn titles_are_extracted_and_trimmed() {
        assert_eq!(super::title("<html><TITLE>  My   App </TITLE>").as_deref(), Some("My App"));
        assert_eq!(super::title("<html><body>no title</body>"), None);
    }
}
