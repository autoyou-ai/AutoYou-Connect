// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `autoyou-connect` — the command-line and server form of AutoYou Connect.
//! It runs the same engine and dashboard as the desktop app, which makes it
//! the way to host a space on a server (Docker, a VPS, a home server).

fn terminal(text: &str) -> String {
    text.chars()
        .filter(|c| (*c == '\n' || !c.is_control()) && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .collect()
}
macro_rules! println { ($($args:tt)*) => { std::println!("{}", crate::terminal(&format!($($args)*))) }; }
macro_rules! eprintln { ($($args:tt)*) => { std::eprintln!("{}", crate::terminal(&format!($($args)*))) }; }

mod mcp;
mod plain;

use autoyou_connect::{Credentials, IrohConfig, NetworkMode, NodeError, SecurityMode, wire::auth::KdfParams, wire::scope};
use autoyou_connect_app::{ApiError, Engine, Platform, dashboard, engine::MY_SPACE, qr};
use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;

#[derive(Parser)]
#[command(
    name = "autoyou-connect",
    version,
    about = "Private connections between your devices: share apps, chat, send files and call. No account needed."
)]
struct Cli {
    /// Folder where AutoYou Connect keeps this device's identity, paired devices and shared apps.
    #[arg(long, global = true, env = "AUTOYOU_CONNECT_HOME")]
    state: Option<PathBuf>,
    /// Print every detail as JSON, for scripts. For pairing-status, pap, peer-link, telegram --ping and bluetooth --scan.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct NetArgs {
    /// Where devices can connect from: public (anywhere, the default), direct (this local
    /// network), quic (straight between devices, never through a relay), loopback (this
    /// computer only), or the https:// address of your own relay; separate several with commas.
    /// A relay passes along encrypted data it cannot read.
    #[arg(long)]
    network: Option<String>,
    /// Always use this port number (UDP), for Docker, WSL or a router that forwards a port. 0 picks any free port.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Extra address to put in invite links, such as a public IP address with a forwarded port. Repeatable.
    #[arg(long)]
    advertise: Vec<SocketAddr>,
    /// Address of the AutoYou Connect page on this computer ("off" for no page).
    #[arg(long, default_value = "127.0.0.1:7766")]
    dashboard: String,
    /// Always use this address and port when you open your AutoYou server in a browser, for example
    /// 127.0.0.1:8067. In Docker, use 0.0.0.0:8067 with `-p 127.0.0.1:8067:8067`.
    #[arg(long, env = "AUTOYOU_CONNECT_PROXY_BIND")]
    proxy_bind: Option<SocketAddr>,
    /// Do not open the AutoYou Connect page in a browser.
    #[arg(long)]
    no_browser: bool,
}

#[derive(Args, Clone, Default)]
struct SecretArgs {
    /// Read the password from this environment variable.
    #[arg(long)]
    password_env: Option<String>,
    /// Ask for the password.
    #[arg(long)]
    password: bool,
    /// Current 6-digit code from the authenticator app.
    #[arg(long)]
    totp: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a local stdio MCP server for coding harnesses. Uses a separate mcp profile.
    Mcp {
        /// Network transport: public, direct, quic, loopback, or your HTTPS relay.
        #[arg(long, default_value = "public")]
        network: String,
    },
    /// Show this device's ID and the folder that holds its data.
    Id,
    /// Let other devices join this one: show an invite link, share apps and chat.
    Host {
        /// Name that other devices see.
        #[arg(long)]
        name: Option<String>,
        /// What this device does: both (host and join), host (host only) or join (join only).
        #[arg(long)]
        role: Option<String>,
        /// Who can join: invite (each invite works for one device), link (anyone with the link),
        /// password (link and password) or password-totp (link, password and 6-digit code). The
        /// AutoYou names normal, secure and secure_professional work too; normal also takes the
        /// password off Telegram Link and the other ways to connect.
        #[arg(long)]
        security: Option<String>,
        /// Make this device a space: everyone who joins sees who is there and shares one chat.
        #[arg(long)]
        space: bool,
        /// Share an app that runs on this computer. TARGET is its port or address: 3000,
        /// http://127.0.0.1:3000, https://localhost:8443 or tcp://127.0.0.1:22. Repeatable.
        #[arg(long = "share", value_name = "NAME=TARGET")]
        shares: Vec<String>,
        /// Share this computer's internet connection.
        #[arg(long)]
        proxy: bool,
        /// Share the internet connection, and also let devices reach this computer and its local network.
        #[arg(long)]
        proxy_lan: bool,
        /// Ask for the password (and code) every time a device connects.
        #[arg(long)]
        strict: bool,
        /// Minutes an invite link stays valid.
        #[arg(long, default_value_t = 10)]
        ttl: u64,
        /// Turn on Telegram Link, so devices can pair through Telegram. Give this computer's bot token from @BotFather.
        #[arg(long, env = "AUTOYOU_TELEGRAM_HOST_TOKEN", hide_env_values = true)]
        telegram_host_token: Option<String>,
        /// Address of the Telegram Bot API, if it is not https://api.telegram.org.
        #[arg(long)]
        telegram_api_base: Option<String>,
        /// Turn on Local Pair, so devices on the same network can pair. Give an address and port, such as 0.0.0.0:8001.
        #[arg(long)]
        local_pair: Option<String>,
        /// Turn on Bluetooth Pair, so nearby devices can pair. Give the name they will see.
        #[arg(long)]
        ble_pair: Option<String>,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Join another device or an AutoYou server.
    Join {
        /// Invite link (ay://c#... or autoyou-connect://connect...), server invite (it starts with /otp) or server address (https://...).
        link: String,
        /// What this device does: both (host and join) or join (join only).
        #[arg(long)]
        role: Option<String>,
        /// Open this shared app on this computer. Default: every shared app.
        #[arg(long = "open", value_name = "SERVICE")]
        apps: Vec<String>,
        /// Send this file as soon as you are connected.
        #[arg(long = "send-file", value_name = "PATH")]
        files: Vec<PathBuf>,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Open an ay:// or autoyou-connect:// link. Works like `join`.
    Open {
        /// The link you received.
        link: String,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Add an app to share, for example: autoyou-connect share web http://127.0.0.1:3000
    Share {
        /// What to call the app, such as photos.
        name: String,
        /// Its port or address, such as 3000 or http://127.0.0.1:3000.
        target: String,
    },
    /// Stop sharing an app.
    Unshare {
        /// The name you gave the app.
        name: String,
    },
    /// Choose who can join. Shows a QR code for your authenticator app when you turn on 6-digit codes.
    Security {
        /// invite, link, password or password-totp (see `host --help`).
        mode: String,
        /// Ask for the password (and code) every time a device connects. Use --strict=false to ask only the first time.
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        strict: Option<bool>,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// List the devices paired with this one.
    Peers,
    /// Remove a paired device. It needs a new invite to join again, or your shareable link if you use one.
    Revoke {
        /// ID of the device, as `peers` shows it.
        id: String,
    },
    /// Choose what a paired device may do.
    Scopes {
        /// ID of the device, as `peers` shows it.
        id: String,
        /// Separated by commas: chat, browser (shared apps), files, media (calls), control (remote
        /// control), proxy (this computer's internet), pap (Personal Agents).
        scopes: String,
    },
    /// List the devices this one has joined.
    Hosts,
    /// Pause a connection until you reconnect.
    Pause { id: String },
    /// Forget a device you joined.
    Forget {
        /// ID of the device, as `hosts` shows it.
        id: String,
    },
    /// Choose what this device does from now on.
    Role {
        /// both (host and join), host (host only) or join (join only).
        mode: String,
    },
    /// List the files you sent and received recently.
    Transfers,
    /// Show which ways to connect are on: Telegram Link, Local Pair, Cloud Pair and Bluetooth Pair.
    PairingStatus,
    /// Share your Personal Agents with devices you trust, and see what they did.
    Pap {
        /// status, invite (make an invite), shares (what you share), allow (choose agents for one
        /// device), audit (recent activity) or kill-switch (pause all shared agents).
        #[arg(default_value = "status", ignore_case = true, hide_possible_values = true,
              value_parser = ["status", "invite", "shares", "allow", "audit", "kill-switch"])]
        action: String,
        /// For `invite`: a PIN the other person must type.
        #[arg(long)]
        pin: Option<String>,
        /// For `invite`: minutes it stays valid.
        #[arg(long, default_value_t = 10)]
        ttl: u64,
        /// For `allow`: the paired device, by the ID that `status` shows.
        #[arg(long)]
        peer: Option<String>,
        /// For `invite` or `allow`: agent names, separated by commas. Without it, `allow` takes every agent away.
        #[arg(long, value_delimiter = ',')]
        agents: Option<Vec<String>>,
    },
    /// Connect with Telegram Link: a Telegram bot on each device sets up the connection.
    Telegram {
        /// The other computer's bot, by its @username (for example @MyPC_Bot).
        #[arg(long)]
        target: String,
        /// This device's bot token from @BotFather.
        #[arg(long, env = "AUTOYOU_TELEGRAM_CLIENT_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Address of the Telegram Bot API, if it is not https://api.telegram.org.
        #[arg(long)]
        api_base: Option<String>,
        /// Only check that the other computer's bot answers.
        #[arg(long)]
        ping: bool,
        /// normal (no password), secure (password) or secure_professional (password and 6-digit code).
        #[arg(long, default_value = "secure")]
        security: String,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Connect with Local Pair, to a device on the same network.
    LocalPair {
        /// Address of the other device, such as http://192.168.1.25:8001.
        url: String,
        /// normal (no password), secure (password) or secure_professional (password and 6-digit code).
        #[arg(long, default_value = "secure")]
        security: String,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Connect with Cloud Pair, to a computer in your AutoYou Cloud account or one shared with you.
    CloudPair {
        /// ID of that computer in AutoYou Cloud.
        server_id: String,
        /// For a computer someone shared with you: the ID of that share. You then need no password.
        #[arg(long)]
        grant: Option<String>,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Connect with Bluetooth Pair, or list the devices nearby.
    Bluetooth {
        /// List the AutoYou devices nearby.
        #[arg(long)]
        scan: bool,
        /// ID of the device to connect to, as the list shows it.
        #[arg(long)]
        target: Option<String>,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        secret: SecretArgs,
    },
    /// Connect two AutoYou apps with an invitation and a reply that you send yourself.
    PeerLink {
        /// Accept this invitation from the other device (its link or its text).
        #[arg(long)]
        accept: Option<String>,
        /// Peer Link key that both devices use (the key or its link).
        #[arg(long, env = "AUTOYOU_PEER_LINK_KEY", hide_env_values = true)]
        key: Option<String>,
        /// Make an invitation for the other device.
        #[arg(long)]
        offer: bool,
        #[command(flatten)]
        net: NetArgs,
    },
}

fn read_password(secret: &SecretArgs, prompt: &str) -> Result<Option<String>, NodeError> {
    if let Some(var) = &secret.password_env {
        return std::env::var(var).map(Some).map_err(|_| NodeError::Invalid(format!("Environment variable {var} is not set.")));
    }
    if secret.password {
        return ask_password(prompt).map(Some);
    }
    Ok(None)
}

fn ask_password(prompt: &str) -> Result<String, NodeError> {
    rpassword::prompt_password(prompt).map_err(|e| {
        tracing::debug!(error = %e, "no password prompt");
        NodeError::Invalid("Couldn't ask for the password here. Run this in a terminal, or use --password-env.".into())
    })
}

fn credentials(secret: &SecretArgs) -> Result<Credentials, NodeError> {
    let mut credentials = match read_password(secret, "Password: ")? {
        Some(password) => Credentials::password(&password),
        None => Credentials::none(),
    };
    if let Some(code) = &secret.totp {
        credentials = credentials.with_totp(code);
    }
    Ok(credentials)
}

fn platform() -> Platform {
    Platform { shell: "cli", calls_in_browser: false, os: std::env::consts::OS }
}

fn network(net: &NetArgs) -> Result<Option<IrohConfig>, NodeError> {
    match &net.network {
        None if net.port == 0 && net.advertise.is_empty() => Ok(None),
        value => {
            let mode: NetworkMode = value.as_deref().unwrap_or("public").parse().map_err(|_| {
                let choices = "public, direct, quic, loopback or the https:// address of your relay";
                NodeError::Invalid(format!("--network must be {choices}."))
            })?;
            Ok(Some(IrohConfig { mode, port: net.port, advertise: net.advertise.clone() }))
        }
    }
}

async fn engine(state: &Option<PathBuf>, net: Option<&NetArgs>, accept: bool) -> Result<Arc<Engine>, NodeError> {
    if let Some(bind) = net.and_then(|n| n.proxy_bind) {
        autoyou_connect_app::server_client::set_default_proxy_bind(Some(bind));
    }
    let config = match net {
        Some(net) => network(net)?,
        None => Some(IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() }),
    };
    Box::pin(autoyou_connect_app::start(state.clone(), config, platform(), accept)).await
}

// The command API contains large pairing futures. Keep them off the CLI's
// aggregate command future, especially on Windows' small main-thread stack.
fn dispatch<'a>(
    engine: &'a Arc<Engine>,
    command: &'a str,
    body: &'a serde_json::Value,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value, ApiError>> + Send + 'a>> {
    Box::pin(autoyou_connect_app::api::dispatch(engine, command, body))
}

async fn apply(state: &Option<PathBuf>, command: &str, body: serde_json::Value) -> Result<serde_json::Value, NodeError> {
    if let Some(reply) = autoyou_connect_app::profile::request(state.as_deref(), command, &body).await? {
        return Ok(reply);
    }
    let engine = engine(state, None, false).await?;
    let result = dispatch(&engine, command, &body).await.map_err(|e| NodeError::Invalid(e.message));
    engine.node.shutdown().await;
    result
}

async fn start_dashboard(engine: &Arc<Engine>, net: &NetArgs) -> Result<(), NodeError> {
    if net.dashboard.eq_ignore_ascii_case("off") {
        return Ok(());
    }
    let listen: SocketAddr = net
        .dashboard
        .parse()
        .map_err(|_| NodeError::Invalid("--dashboard needs an address and port, such as 127.0.0.1:7766, or off.".into()))?;
    let served = match dashboard::serve(engine.clone(), listen).await {
        Ok(served) => served,
        // Another instance owns the default port: take any free one.
        Err(_) => {
            dashboard::serve(engine.clone(), SocketAddr::new(listen.ip(), 0)).await.map_err(|e| NodeError::Invalid(e.message))?
        }
    };
    println!("Open AutoYou Connect in a browser: {}", served.url);
    if !net.no_browser
        && let Err(e) = autoyou_connect_app::profile::open_private_page(&engine.state_dir, &served.url)
    {
        eprintln!("{e}");
    }
    Ok(())
}

fn print_events(engine: &Arc<Engine>) {
    let mut events = engine.events.subscribe();
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            match event["type"].as_str() {
                Some("session") => {
                    let what = if event["role"] == "host" { "A device connected to you" } else { "You are connected" };
                    println!("{what}: {}", event["remote"].as_str().unwrap_or(""))
                }
                // A file on its own has no text. The transfer line below reports it.
                Some("chat") if event["message"]["mine"] != true && event["message"]["text"].as_str() != Some("") => println!(
                    "[{}] {}: {}",
                    short(event["conversation"].as_str().unwrap_or("")),
                    event["message"]["from_name"].as_str().unwrap_or("another device"),
                    event["message"]["text"].as_str().unwrap_or("")
                ),
                Some("call") => {
                    tracing::debug!(event = %event["event"], "call event");
                    let who = event["name"].as_str().unwrap_or("Another device");
                    match event["event"]["state"].as_str() {
                        Some("invite") => println!("{who} is calling. Open the AutoYou Connect page to answer."),
                        Some("ended") => println!("The call with {who} ended."),
                        _ => {}
                    }
                }
                Some("transfer") => {
                    let t = &event["transfer"];
                    if matches!(t["status"].as_str(), Some("completed" | "failed")) {
                        println!(
                            "{}: {} ({} bytes){}",
                            if t["status"] == "completed" { "File complete" } else { "File failed" },
                            t["filename"].as_str().unwrap_or("file"),
                            t["size"].as_u64().unwrap_or(0),
                            t["saved_path"].as_str().map(|p| format!(", at {p}")).unwrap_or_default()
                        );
                    }
                }
                Some("closed") => {
                    let reason = event["reason"].as_str().unwrap_or("");
                    tracing::debug!(reason, "connection closed");
                    println!(
                        "Disconnected.{}",
                        if reason.contains("revoked") { " These devices are no longer paired." } else { "" }
                    );
                }
                _ => {}
            }
        }
    });
}

fn short(id: &str) -> String {
    if id == MY_SPACE { "space".into() } else { autoyou_connect_app::engine::short_id(id) }
}

/// Lines typed in the terminal go to every live conversation.
async fn console(engine: Arc<Engine>, ttl: Duration) {
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            // No terminal (service, Docker, link handler): run until Ctrl+C.
            _ => return std::future::pending().await,
        };
        match line.trim() {
            "" => {}
            "/quit" | "/exit" => break,
            "/link" | "/ticket" => match engine.node.ticket(Some(ttl)) {
                Ok(link) => print_link(&link),
                Err(e) => eprintln!("{e}"),
            },
            "/files" | "/transfers" => {
                plain::files(&engine.transfers.list(None)).iter().for_each(|line| println!("{line}"));
            }
            cmd if cmd.starts_with("/role ") => {
                let wanted = cmd.trim_start_matches("/role ").trim();
                match engine.set_role(wanted) {
                    Ok(v) => println!("This device's role: {}", role_text(v["role"].as_str().unwrap_or(wanted))),
                    Err(e) => eprintln!("{e}"),
                }
            }
            cmd if cmd.starts_with("/send ") => {
                let raw_path = cmd.trim_start_matches("/send ").trim();
                let path = PathBuf::from(raw_path);
                let targets = live_targets(&engine.state());
                if targets.is_empty() {
                    println!("Nobody is connected yet.");
                }
                for target in targets {
                    match engine.send_file_path(&target, path.clone(), None, None, None, String::new(), None).await {
                        Ok(t) => println!(
                            "Sending {} ({} bytes)",
                            t["filename"].as_str().unwrap_or(""),
                            t["size"].as_u64().unwrap_or(0)
                        ),
                        Err(e) => eprintln!("{e}"),
                    }
                }
            }
            "/proxy" => {
                let mut found = false;
                if let Some(spaces) = engine.state()["spaces"].as_array() {
                    for s in spaces {
                        if let Some(url) = s["proxy_url"].as_str() {
                            found = true;
                            println!("Open {} in your browser: {url}", s["name"].as_str().unwrap_or("your AutoYou server"));
                            if let Some(tok) = s["proxy_token"].as_str() {
                                println!("  Access key: {tok}");
                            }
                        }
                    }
                }
                if !found {
                    println!("You are not connected to an AutoYou server.");
                }
            }
            "/help" => println!(
                "Type a message and press Enter to send it.\n\
                 /proxy                    show the address that opens your AutoYou server in a browser\n\
                 /send <path>              send a file\n\
                 /files                    list the files you sent and received\n\
                 /role <both|host|join>    choose what this device does: both, host only or join only\n\
                 /link                     show a new invite link\n\
                 /quit                     stop"
            ),
            text => {
                let targets = live_targets(&engine.state());
                if targets.is_empty() {
                    println!("Nobody is connected yet.");
                }
                for target in targets {
                    if let Err(error) = engine.chat(&target, text).await {
                        eprintln!("{error}");
                    }
                }
            }
        }
    }
}

/// The role names the app shows for the `both`, `host` and `client` settings.
fn role_text(role: &str) -> &str {
    match role {
        "both" => "Both (host and join)",
        "host" => "Host only",
        "client" => "Join only",
        other => other,
    }
}

fn who_can_join(mode: SecurityMode) -> &'static str {
    match mode {
        SecurityMode::Invite => "one device per invite",
        SecurityMode::Link => "anyone with the link",
        SecurityMode::Password => "people with the link and the password",
        SecurityMode::PasswordTotp => "people with the link, the password and a 6-digit code",
    }
}

/// Say which device a pairing reached; the technical details go to the log.
fn print_connected(engine: &Arc<Engine>, joined: &serde_json::Value, way: &str) {
    tracing::info!(transport = %joined["transport"], conversation = %joined["conversation"], "connected");
    let conv = joined["conversation"].as_str().unwrap_or_default();
    println!("Connected to {} with {way}.", joined["server_name"].as_str().unwrap_or("the other device"));
    if let Some(spaces) = engine.state()["spaces"].as_array()
        && let Some(space) = spaces.iter().find(|s| s["id"].as_str() == Some(conv))
        && let Some(url) = space["proxy_url"].as_str()
    {
        println!("Open in your browser: {url}");
        if let Some(tok) = space["proxy_token"].as_str() {
            println!("Access key: {tok}");
        }
    }
    println!("Type a message to chat, /proxy for the browser address, /help for more, or /quit to leave.");
}

fn live_targets(state: &serde_json::Value) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    // A device set to Join only hosts no space, even when the switch is still on.
    if state["my_space"]["enabled"] == true && state["sharing"]["accepting"] == true {
        targets.push(MY_SPACE.into());
    } else {
        targets.extend(state["visitors"].as_array().into_iter().flatten().filter_map(|v| v["id"].as_str().map(str::to_string)));
    }
    targets.extend(
        state["spaces"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["status"] == "online")
            .filter_map(|s| s["id"].as_str().map(str::to_string)),
    );
    targets
}

fn print_link(link: &str) {
    println!("\n{}", qr::terminal(link));
    println!("Invite link (send it privately):\n{link}\n");
}

async fn run(cli: Cli) -> Result<(), NodeError> {
    let state = cli.state;
    let as_json = cli.json;
    let command = match cli.command {
        Command::Open { link, net, secret } => {
            Command::Join { link, role: None, apps: Vec::new(), files: Vec::new(), net, secret }
        }
        other => other,
    };
    match command {
        Command::Mcp { network } => {
            tokio::spawn(mcp::run(state, network)).await.map_err(|e| NodeError::Invalid(format!("MCP worker stopped: {e}")))?
        }
        Command::Open { .. } => Err(NodeError::Invalid("unreachable".into())),
        Command::Id => {
            let snapshot = apply(&state, "state", json!({})).await?;
            let folder = state.unwrap_or_else(autoyou_connect::auth::store::default_state_dir);
            println!("Device ID: {}", snapshot["me"]["id"].as_str().unwrap_or_default());
            println!("Data folder: {}", folder.display());
            Ok(())
        }
        Command::Host {
            name,
            role,
            security,
            space,
            shares,
            proxy,
            proxy_lan,
            strict,
            ttl,
            telegram_host_token,
            telegram_api_base,
            local_pair,
            ble_pair,
            net,
            secret,
        } => {
            let engine = engine(&state, Some(&net), true).await?;
            if let Some(role) = &role {
                engine.set_role(role).map_err(|e| NodeError::Invalid(e.message))?;
            }
            let node = &engine.node;
            if let Some(name) = &name {
                node.host().set_name(name)?;
            }
            if let Some(mode) = security {
                apply_security(&engine, &mode, &secret)?;
            }
            if strict {
                node.host().set_password_every_session(true)?;
            }
            if let Some(tok) = telegram_host_token {
                let r = dispatch(
                    &engine,
                    "telegram-host-configure",
                    &json!({"enabled": true, "bot_token": tok, "api_base": telegram_api_base}),
                )
                .await
                .map_err(|e| NodeError::Invalid(e.message))?;
                println!("Telegram Link is on. Devices can pair through @{}.", r["bot_username"].as_str().unwrap_or("bot"));
            }
            if let Some(bind) = local_pair {
                let r = dispatch(&engine, "local-pair-host", &json!({"enabled": true, "bind": bind}))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                println!("Local Pair is on. Devices on this network can pair at {}", r["url"].as_str().unwrap_or(&bind));
            }
            if let Some(adv) = ble_pair {
                let r = dispatch(&engine, "ble-host-configure", &json!({"enabled": true, "name": adv}))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                println!("Bluetooth Pair is on. Nearby devices see {}.", r["advertised_name"].as_str().unwrap_or("AutoYou"));
            }
            let pairing = &engine.pairing.status().await;
            let turned_on =
                ["telegram_link", "local_pair", "bluetooth_pair"].iter().any(|way| pairing[*way]["host_running"] == true);
            let needs = &pairing["host_pairing"];
            if turned_on && needs["security_mode"] != "normal" && needs["password_set"] != true {
                println!(
                    "Devices can't pair in these ways yet, because this device has no password. Start again with \
                     --security password, or with --security normal to let them pair without one."
                );
            }
            if space {
                engine.set_space(true).map_err(|e| NodeError::Invalid(e.message))?;
            }
            for share in &shares {
                let (name, target) = share
                    .split_once('=')
                    .ok_or_else(|| NodeError::Invalid(format!("Write --share {share} as NAME=TARGET, for example web=3000.")))?;
                let spec = node.share(name, target)?;
                println!("Sharing {} ({})", spec.name, spec.target);
            }
            if proxy || proxy_lan {
                node.share_proxy("internet", proxy_lan)?;
                println!(
                    "Sharing this computer's internet connection as 'internet'{}",
                    if proxy_lan { ", with this computer and its local network" } else { "" }
                );
            }
            let _ = engine.update_settings(|s| s.onboarded = true);
            let snapshot = node.host().snapshot();
            println!("{} is ready. Device ID: {}", snapshot.name, node.endpoint_id());
            println!("Who can join: {}", who_can_join(snapshot.security));
            if snapshot.space {
                println!("This device is a space: everyone who joins shares one chat.");
            }
            print_events(&engine);
            print_link(&node.ticket(Some(Duration::from_secs(ttl * 60)))?);
            start_dashboard(&engine, &net).await?;
            println!("Type a message to chat, /link for a new invite link, /help for more, or /quit to stop.");
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(ttl * 60)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::Join { link, role, apps, files, net, secret } => {
            let engine = engine(&state, Some(&net), true).await?;
            if let Some(role) = &role {
                engine.set_role(role).map_err(|e| NodeError::Invalid(e.message))?;
            }
            print_events(&engine);
            let mut credentials = credentials(&secret)?;
            let joined = match engine.join(&link, &credentials).await {
                Ok(joined) => joined,
                Err(error) if error.code == "password_required" && secret.password_env.is_none() => {
                    let password = rpassword::prompt_password("Password: ").map_err(|e| NodeError::Invalid(e.to_string()))?;
                    credentials = Credentials::password(&password);
                    if let Some(code) = &secret.totp {
                        credentials = credentials.with_totp(code);
                    }
                    join_with_code(&engine, &link, credentials).await?
                }
                Err(error) if error.code == "code_required" => join_with_code(&engine, &link, credentials).await?,
                Err(error) => return Err(NodeError::Invalid(error.message)),
            };
            let conversation = joined["conversation"].as_str().unwrap_or_default().to_string();
            for file_path in files {
                match engine.send_file_path(&conversation, file_path, None, None, None, String::new(), None).await {
                    Ok(t) => {
                        println!("Sending {} ({} bytes)", t["filename"].as_str().unwrap_or(""), t["size"].as_u64().unwrap_or(0))
                    }
                    Err(error) => eprintln!("Could not send the file: {error}"),
                }
            }
            let wanted: Vec<String> = if apps.is_empty() {
                engine.state()["spaces"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|s| s["id"] == conversation.as_str())
                    .and_then(|s| s["apps"].as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            } else {
                apps
            };
            for app in wanted {
                match engine.open_app(&conversation, &app).await {
                    Ok(url) => println!("{}: {url}", plain::app(&app)),
                    Err(error) => eprintln!("Could not open {app}: {error}"),
                }
            }
            start_dashboard(&engine, &net).await?;
            println!("Connected. Type a message to chat, /help for more, or /quit to leave.");
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(600)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::Share { name, target } => {
            let spec = apply(&state, "share", json!({"name":name,"target":target})).await?;
            println!(
                "Added {} ({}) to the apps you share.",
                spec["name"].as_str().unwrap_or(&name),
                spec["target"].as_str().unwrap_or(&target)
            );
            Ok(())
        }
        Command::Unshare { name } => {
            if apply(&state, "unshare", json!({"name":name})).await?["removed"] == true {
                println!("Stopped sharing {name}.");
            } else {
                println!("You are not sharing an app named {name}.");
            }
            Ok(())
        }
        Command::Security { mode, strict, secret } => {
            let engine = engine(&state, None, false).await?;
            apply_security(&engine, &mode, &secret)?;
            if let Some(strict) = strict {
                engine.node.host().set_password_every_session(strict)?;
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::Peers => {
            let snapshot = apply(&state, "state", json!({})).await?;
            let mut peers = snapshot["devices"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|peer| peer.get("pairing_session").is_none())
                .peekable();
            if peers.peek().is_none() {
                println!("No paired devices yet.");
            }
            for peer in peers {
                let scopes = peer["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>();
                println!(
                    "{} may use: {}. ID: {}",
                    plain::name(peer["name"].as_str()),
                    plain::permissions(&scopes),
                    peer["id"].as_str().unwrap_or_default()
                );
            }
            Ok(())
        }
        Command::Revoke { id } => {
            let result = apply(&state, "revoke", json!({"id":id})).await?;
            println!("{}", if result["removed"] == true { "Device removed." } else { "No paired device has that ID." });
            Ok(())
        }
        Command::Scopes { id, scopes } => {
            let mut scopes: Vec<String> = scopes.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let choices: Vec<&str> = scope::CONNECT_ALL.iter().copied().filter(|s| *s != scope::PEER).collect();
            if let Some(unknown) = scopes.iter().find(|s| !choices.contains(&s.as_str())) {
                let message = format!("{unknown} is not a permission. Choose from: {}.", choices.join(", "));
                return Err(NodeError::Invalid(message));
            }
            scopes.push(scope::PEER.into());
            apply(&state, "permissions", json!({"id":id,"permissions":scopes})).await?;
            println!("Permissions changed.");
            Ok(())
        }
        Command::Hosts => {
            let snapshot = apply(&state, "state", json!({})).await?;
            let mut hosts =
                snapshot["spaces"].as_array().into_iter().flatten().filter(|host| host.get("server_url").is_none()).peekable();
            if hosts.peek().is_none() {
                println!("You have not joined a device yet.");
            }
            for host in hosts {
                let apps: Vec<&str> =
                    host["apps"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(plain::app)).collect();
                let apps = if apps.is_empty() { "nothing".into() } else { apps.join(", ") };
                println!(
                    "{} shares: {apps}. ID: {}",
                    plain::name(host["name"].as_str()),
                    host["id"].as_str().unwrap_or_default()
                );
            }
            Ok(())
        }
        Command::Pause { id } => {
            apply(&state, "disconnect", json!({"id":id})).await?;
            println!("Connection paused.");
            Ok(())
        }
        Command::Forget { id } => {
            apply(&state, "leave", json!({"id":id})).await?;
            println!("Device forgotten.");
            Ok(())
        }
        Command::Role { mode } => {
            let res = apply(&state, "role", json!({"role":mode})).await?;
            println!("This device's role: {}", role_text(res["role"].as_str().unwrap_or(&mode)));
            Ok(())
        }
        Command::Transfers => {
            let list = apply(&state, "transfers", json!({})).await?;
            if let Some(items) = list.as_array() {
                plain::files(items).iter().for_each(|line| println!("{line}"));
            }
            Ok(())
        }
        Command::PairingStatus => {
            let status = apply(&state, "pairing-status", json!({})).await?;
            plain::print(&status, as_json, plain::pairing_status);
            Ok(())
        }
        Command::Telegram { target, token, api_base, ping, security, net, secret } => {
            let engine = engine(&state, Some(&net), true).await?;
            if ping {
                let pong = dispatch(
                    &engine,
                    "telegram-client-ping",
                    &json!({"device_bot_token": token, "target_bot": target, "api_base": api_base}),
                )
                .await
                .map_err(|e| NodeError::Invalid(e.message))?;
                plain::print(&pong, as_json, plain::telegram_answer);
                engine.node.shutdown().await;
                return Ok(());
            }
            let pw = read_password(&secret, "Password of the other device: ")?.unwrap_or_default();
            print_events(&engine);
            let joined = dispatch(
                &engine,
                "telegram-client-connect",
                &json!({
                    "device_bot_token": token,
                    "target_bot": target,
                    "api_base": api_base,
                    "password": pw,
                    "code": secret.totp,
                    "security_mode": security,
                    "tier": "a",
                }),
            )
            .await
            .map_err(|e| NodeError::Invalid(e.message))?;
            print_connected(&engine, &joined, "Telegram Link");
            start_dashboard(&engine, &net).await?;
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(600)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::LocalPair { url, security, net, secret } => {
            let engine = engine(&state, Some(&net), true).await?;
            let pw = read_password(&secret, "Password of the other device: ")?.unwrap_or_default();
            print_events(&engine);
            let joined = dispatch(
                &engine,
                "local-pair-connect",
                &json!({"url": url, "password": pw, "code": secret.totp, "security_mode": security}),
            )
            .await
            .map_err(|e| NodeError::Invalid(e.message))?;
            print_connected(&engine, &joined, "Local Pair");
            start_dashboard(&engine, &net).await?;
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(600)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::CloudPair { server_id, grant, net, secret } => {
            let engine = engine(&state, Some(&net), true).await?;
            let pw = read_password(&secret, "Password of the other device: ")?.unwrap_or_default();
            print_events(&engine);
            let joined = dispatch(
                &engine,
                "cloud-pair-connect",
                &json!({"server_device_id": server_id, "grant_id": grant, "password": pw, "code": secret.totp, "security_mode": "secure", "tier": "a"}),
            )
            .await
            .map_err(|e| NodeError::Invalid(e.message))?;
            print_connected(&engine, &joined, "Cloud Pair");
            start_dashboard(&engine, &net).await?;
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(600)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::Bluetooth { scan, target, net, secret } => {
            let engine = engine(&state, Some(&net), true).await?;
            if scan || target.is_none() {
                let res =
                    dispatch(&engine, "ble-scan", &json!({"seconds": 4})).await.map_err(|e| NodeError::Invalid(e.message))?;
                plain::print(&res, as_json, plain::bluetooth_devices);
                engine.node.shutdown().await;
                return Ok(());
            }
            let pw = read_password(&secret, "Password of the other device: ")?.unwrap_or_default();
            print_events(&engine);
            let joined = dispatch(
                &engine,
                "ble-pair-connect",
                &json!({"target_id": target.unwrap(), "password": pw, "code": secret.totp, "security_mode": "secure", "tier": "a"}),
            )
            .await
            .map_err(|e| NodeError::Invalid(e.message))?;
            print_connected(&engine, &joined, "Bluetooth Pair");
            start_dashboard(&engine, &net).await?;
            tokio::select! {
                _ = console(engine.clone(), Duration::from_secs(600)) => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            engine.node.shutdown().await;
            Ok(())
        }
        Command::Pap { action, pin, ttl, peer, agents } => {
            let action = action.to_ascii_lowercase();
            if let Some(unknown) = agents.iter().flatten().find(|name| !plain::is_agent(name)) {
                let message = format!("There is no agent named {unknown}. To see the names, use: autoyou-connect pap shares");
                return Err(NodeError::Invalid(message));
            }
            let (command, body) = match action.as_str() {
                "invite" => (
                    "pap-invite",
                    json!({"minutes":ttl,"pin":pin.unwrap_or_default(),"allowed_agents":agents,"embed_connect_ticket":true}),
                ),
                "allow" => (
                    "pap-set-peer-agents",
                    json!({"peer_id":peer.unwrap_or_default(),"allowed_agents":agents.unwrap_or_default()}),
                ),
                "shares" => ("pap-agent-shares", json!({})),
                "audit" => ("pap-audit-log", json!({"limit":50})),
                "kill-switch" => ("pap-kill-switch", json!({})),
                _ => ("pap-status", json!({})),
            };
            let mut owner = None;
            let res = if action == "invite" {
                if let Some(reply) = autoyou_connect_app::profile::request(state.as_deref(), command, &body).await? {
                    reply
                } else {
                    let engine = autoyou_connect_app::start(state, None, platform(), true).await?;
                    let result = dispatch(&engine, command, &body).await.map_err(|e| NodeError::Invalid(e.message))?;
                    owner = Some(engine);
                    eprintln!("Keep this window open until the other device connects. Press Ctrl+C to stop hosting.");
                    result
                }
            } else {
                apply(&state, command, body).await?
            };
            if action == "invite"
                && !as_json
                && let Some(link) = res.get("deep_link").and_then(|v| v.as_str())
            {
                // A long invite makes a code wider than most terminals, and a wrapped one can't be scanned.
                let code = qr::terminal(link);
                if code.lines().next().is_some_and(|line| line.chars().count() <= 100) {
                    println!("{code}");
                }
                println!("Agent invite (send it privately):\n{link}\n");
            }
            plain::print(
                &res,
                as_json,
                match action.as_str() {
                    "invite" => plain::agent_invite,
                    "allow" => plain::allowed_agents,
                    "shares" => plain::shared_agents,
                    "audit" => plain::agent_activity,
                    "kill-switch" => plain::agents_paused,
                    _ => plain::agents_status,
                },
            );
            if let Some(engine) = owner {
                tokio::select! {_=tokio::signal::ctrl_c()=>{},()=tokio::time::sleep(Duration::from_secs(ttl.clamp(1,7*24*60)*60))=>{}}
                engine.node.shutdown().await;
            }
            Ok(())
        }
        Command::PeerLink { accept, key, offer, net } => {
            let engine = engine(&state, Some(&net), true).await?;
            print_events(&engine);
            if let Some(msg) = accept {
                let res = dispatch(&engine, "peer-link-accept", &json!({ "message": msg, "authenticator": key }))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                if as_json {
                    println!("{res}");
                } else {
                    println!("Reply ready for {}.", res["peer_name"].as_str().unwrap_or("the other device"));
                    if let Some(url) = res["share_url"].as_str() {
                        println!("\nReply link:\n{url}\n");
                    }
                    if let Some(reply) = res["reply"].as_str() {
                        println!("The same reply as text:\n{reply}\n");
                    }
                    println!("Send the reply back to that device. Waiting for it to connect…");
                }
                start_dashboard(&engine, &net).await?;
                tokio::select! {
                    _ = console(engine.clone(), Duration::from_secs(600)) => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            } else if offer {
                let res = dispatch(&engine, "peer-link-offer", &json!({ "authenticator": key }))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                if as_json {
                    println!("{res}");
                } else {
                    println!("Peer Link key: {}", res["authenticator"].as_str().unwrap_or(""));
                    if let Some(url) = res["share_url"].as_str() {
                        println!("\nInvitation link:\n{url}\n");
                    }
                    if let Some(cmd) = res["command"].as_str() {
                        println!("The same invitation as text:\n{cmd}\n");
                    }
                    println!("Send the invitation to the other device. Then paste its reply here and press Enter:");
                }
                let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
                let mut buf = String::new();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !buf.is_empty() {
                        buf.push('\n');
                    }
                    buf.push_str(line.trim());
                    if buf.contains("v3.") || buf.contains("#message=") {
                        break;
                    }
                }
                let joined = dispatch(&engine, "peer-link-complete", &json!({ "answer": buf }))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                print_connected(&engine, &joined, "Peer Link");
                start_dashboard(&engine, &net).await?;
                tokio::select! {
                    _ = console(engine.clone(), Duration::from_secs(600)) => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            } else {
                let res = dispatch(&engine, "peer-link-key", &json!({ "key": key }))
                    .await
                    .map_err(|e| NodeError::Invalid(e.message))?;
                if as_json {
                    println!("{res}");
                } else {
                    println!("Peer Link key: {}", res["key"].as_str().unwrap_or(""));
                    if let Some(url) = res["key_share_url"].as_str() {
                        println!("Key link: {url}");
                    }
                }
            }
            engine.node.shutdown().await;
            Ok(())
        }
    }
}

async fn join_with_code(engine: &Arc<Engine>, link: &str, credentials: Credentials) -> Result<serde_json::Value, NodeError> {
    match engine.join(link, &credentials).await {
        Err(error) if error.code == "code_required" => {
            eprint!("6-digit code from the authenticator app: ");
            let mut code = String::new();
            std::io::stdin().read_line(&mut code).map_err(|e| NodeError::Invalid(e.to_string()))?;
            engine.join(link, &credentials.with_totp(code.trim())).await.map_err(|e| NodeError::Invalid(e.message))
        }
        other => other.map_err(|e| NodeError::Invalid(e.message)),
    }
}

fn apply_security(engine: &Arc<Engine>, mode: &str, secret: &SecretArgs) -> Result<(), NodeError> {
    let normal = mode.trim().eq_ignore_ascii_case("normal");
    let mode: SecurityMode = mode
        .parse()
        .map_err(|_| NodeError::Invalid(format!("{mode} is not a choice. Use invite, link, password or password-totp.")))?;
    let host = engine.node.host();
    let password = if mode.needs_password() {
        match read_password(secret, "New password (8+ characters): ")? {
            Some(password) => Some(password),
            None if host.snapshot().password.is_some() => None,
            None => Some(ask_password("New password (8+ characters): ")?),
        }
    } else {
        None
    };
    if password.as_ref().is_some_and(|p| p.chars().count() < 8) {
        return Err(NodeError::Invalid("Use a password of at least 8 characters.".into()));
    }
    let totp_fresh = host.set_security(mode, password.as_deref(), true, KdfParams::default())?;
    if normal {
        // Asked for by name, so it also takes the password off the other ways to connect.
        let open = autoyou_connect_pairing::autopair::AutoPairSecurityMode::Normal;
        engine.pairing.sync_host_security(open, None, None).map_err(|e| NodeError::Invalid(e.message))?;
    } else {
        let totp_b32 = totp_fresh.as_ref().map(|s| s.to_base32());
        engine
            .pairing
            .adopt_sharing_password(mode.needs_totp(), password.as_deref(), totp_b32.as_deref())
            .map_err(|e| NodeError::Invalid(e.message))?;
    }
    if let Some(secret) = totp_fresh {
        let uri = secret.otpauth_uri("AutoYou Connect", &host.snapshot().name);
        println!("Scan this with your authenticator app:\n{}\n{uri}\n", qr::terminal(&uri));
    }
    println!("Who can join: {}", who_can_join(mode));
    if password.is_some() {
        println!("Telegram Link and the other ways to connect now ask for this password too.");
    } else if mode.needs_password() {
        println!("To see what Telegram Link and the other ways to connect ask for, use: autoyou-connect pairing-status");
    } else if normal {
        println!(
            "Telegram Link and the other ways to connect now ask for no password. Local Pair asks you to approve each passwordless LAN connection."
        );
    }
    Ok(())
}

fn main() {
    // Windows gives the main thread 1 MiB of stack. Pairing in a debug build needs more.
    match std::thread::Builder::new().stack_size(8 * 1024 * 1024).spawn(start) {
        Ok(app) => {
            if app.join().is_err() {
                std::process::exit(101);
            }
        }
        Err(error) => {
            eprintln!("autoyou-connect: {error}");
            std::process::exit(1);
        }
    }
}

#[tokio::main]
async fn start() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("AUTOYOU_CONNECT_LOG").unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    if let Err(error) = Box::pin(run(Cli::parse())).await {
        match error {
            // Already a full sentence for the person.
            NodeError::Invalid(message) => eprintln!("autoyou-connect: {message}"),
            error => eprintln!("autoyou-connect: {}", ApiError::from(error).message),
        }
        std::process::exit(1);
    }
}

#[test]
fn terminal_removes_untrusted_controls() {
    assert_eq!(terminal("hi\x1b[2J\r\x07\u{202e}ok"), "hi[2Jok");
}

#[test]
fn terminal_output_strips_controls_and_direction_overrides() {
    assert_eq!(terminal("first\n\u{1b}[2Jhi\r\u{009b}\u{202e}\u{2066}there"), "first\n[2Jhithere");
}
