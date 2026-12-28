// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The process holding the profile lock owns every state change. The CLI
//! authenticates both ends with independent per-run values from a private file.
use crate::Engine;
use autoyou_connect::{NodeError, auth::store, wire::auth::b64};
use serde_json::{Value, json};
use std::{io, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const FILE: &str = ".control.json";
fn unavailable(e: impl std::fmt::Display) -> NodeError {
    NodeError::Invalid(format!("Couldn't reach the app using this profile. {e}"))
}
async fn read(socket: &mut TcpStream) -> io::Result<Value> {
    let size = socket.read_u32().await?;
    if size > 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; size as usize];
    socket.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}
async fn write(socket: &mut TcpStream, data: Value) -> io::Result<()> {
    let data = serde_json::to_vec(&data)?;
    socket.write_u32(u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?).await?;
    socket.write_all(&data).await
}
async fn handle(engine: Arc<Engine>, mut socket: TcpStream, keys: Arc<Value>) -> io::Result<()> {
    write(&mut socket, keys["server"].clone()).await?;
    let req = read(&mut socket).await?;
    let command = req["command"].as_str().unwrap_or_default();
    if req["client"] != keys["client"]
        || !matches!(
            command,
            "revoke"
                | "permissions"
                | "role"
                | "disconnect"
                | "leave"
                | "pap-invite"
                | "pap-set-peer-agents"
                | "pap-agent-shares"
                | "pap-audit-log"
                | "pap-kill-switch"
                | "pap-status"
                | "pairing-status"
                | "share"
                | "unshare"
                | "transfers"
                | "state"
        )
    {
        return Ok(());
    }
    let reply = match crate::api::dispatch(&engine, command, &req["body"]).await {
        Ok(data) => json!({"result":data}),
        Err(e) => json!({"error":e.message}),
    };
    write(&mut socket, reply).await
}
pub async fn listen(engine: &Arc<Engine>) -> Result<(), NodeError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(unavailable)?;
    let keys = Arc::new(json!({"port":listener.local_addr().map_err(unavailable)?.port(),
        "server":b64(&autoyou_connect::auth::random_bytes::<32>()?),
        "client":b64(&autoyou_connect::auth::random_bytes::<32>()?)}));
    store::write_atomic(&engine.state_dir.join(FILE), keys.to_string().as_bytes())?;
    let engine = engine.clone();
    tokio::spawn(async move {
        let limit = Arc::new(tokio::sync::Semaphore::new(8));
        loop {
            let Ok((socket, _)) = (tokio::select! {biased; ()=engine.node.stopped()=>return, res=listener.accept()=>res}) else {
                return;
            };
            let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
            let (engine, keys) = (engine.clone(), keys.clone());
            tokio::spawn(async move {
                let _permit = permit;
                tokio::select! {biased; ()=engine.node.stopped()=>{}, _=tokio::time::timeout(Duration::from_secs(15),handle(engine.clone(),socket,keys))=>{}}
            });
        }
    });
    Ok(())
}

/// None means there was no owner. On any IPC failure the CLI must fail closed.
pub async fn request(dir: Option<&Path>, command: &str, body: &Value) -> Result<Option<Value>, NodeError> {
    let dir = dir.map_or_else(store::default_state_dir, Path::to_path_buf);
    let file = match std::fs::File::options().read(true).write(true).open(dir.join(".profile.lock")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(unavailable)?,
    };
    match file.try_lock() {
        Ok(()) => return Ok(None),
        Err(std::fs::TryLockError::WouldBlock) => {}
        Err(e) => return Err(unavailable(e)),
    }
    let keys: Value = serde_json::from_slice(&std::fs::read(dir.join(FILE)).map_err(unavailable)?).map_err(unavailable)?;
    let port = keys["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| unavailable("Missing port."))?;
    let response = tokio::time::timeout(Duration::from_secs(16), async {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).await?;
        if !keys["server"].is_string() || read(&mut socket).await? != keys["server"] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        write(&mut socket, json!({"command":command,"body":body,"client":keys["client"]})).await?;
        read(&mut socket).await
    })
    .await
    .map_err(unavailable)?
    .map_err(unavailable)?;
    if let Some(message) = response["error"].as_str() {
        return Err(NodeError::Invalid(message.into()));
    }
    Ok(Some(response["result"].clone()))
}

/// Launchers expose their arguments to other processes. Open an owner-only
/// document, and keep the loopback token out of command lines.
pub fn browser_page(dir: &Path, url: &str) -> Result<std::path::PathBuf, NodeError> {
    let path = dir.join(format!(".launch-{}.html", b64(&autoyou_connect::auth::random_bytes::<16>()?)));
    let target = url.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
    store::write_atomic(
        &path,
        format!(
            r#"<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url={target}">"#
        )
        .as_bytes(),
    )?;
    let cleanup = path.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(45));
        let _ = std::fs::remove_file(cleanup);
    });
    path.canonicalize().map_err(unavailable)
}

pub fn open_private_page(dir: &Path, url: &str) -> Result<(), NodeError> {
    let path = browser_page(dir, url)?;
    let program = if cfg!(windows) {
        "explorer.exe"
    } else if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let result = std::process::Command::new(program).arg(&path).spawn();
    #[cfg(target_os = "linux")]
    let result = result
        .or_else(|e| if crate::linux::is_wsl() { std::process::Command::new("wslview").arg(&path).spawn() } else { Err(e) });
    result.map(|_| ()).map_err(|e| NodeError::Invalid(format!("Couldn't open this page: {e}")))
}
