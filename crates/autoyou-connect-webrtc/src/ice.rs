// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust ICE candidate discovery:
//! - Non-loopback host IP enumeration (filtering link-local/down interfaces)
//! - RFC 5389 STUN Binding client (`XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`)
//! - RFC 5766 TURN UDP client (`Allocate`, long-term HMAC-SHA1 auth,
//!   `CreatePermission`, `Send` / `Data` indication framing, `Refresh`).

use hmac::{Hmac, KeyInit, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{UdpSocket, lookup_host};
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const TURN_ALLOCATE_REQUEST: u16 = 0x0003;
const TURN_ALLOCATE_SUCCESS: u16 = 0x0103;
const TURN_ALLOCATE_ERROR: u16 = 0x0113;
const TURN_REFRESH_REQUEST: u16 = 0x0004;
const TURN_CREATE_PERM_REQUEST: u16 = 0x0008;
const TURN_SEND_INDICATION: u16 = 0x0016;
const TURN_DATA_INDICATION: u16 = 0x0017;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// One ICE server specification (STUN or TURN with optional long-term credentials).
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServerSpec {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential: String,
}

impl std::fmt::Debug for IceServerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IceServerSpec").field("url_count", &self.urls.len()).finish_non_exhaustive()
    }
}

const FILE_ERROR: &str = "Check the private call settings file and its access permissions.";

/// An explicit operator list supersedes all discovered and default helpers.
/// Read at call time so a short-lived credential can be rotated without restart.
pub fn private_servers() -> Result<Option<Vec<IceServerSpec>>, &'static str> {
    let Some(path) = std::env::var_os("AUTOYOU_CONNECT_ICE_SERVERS_FILE") else { return Ok(None) };
    read_private_servers(std::path::Path::new(&path)).map(Some)
}

/// Settings imports are scoped to this profile. An operator file always wins.
pub fn for_profile(profile: Option<&std::path::Path>) -> Result<Option<Vec<IceServerSpec>>, &'static str> {
    if let Some(servers) = private_servers()? {
        return Ok(Some(servers));
    }
    let Some(profile) = profile else { return Ok(None) };
    let path = std::path::absolute(profile).map_err(|_| FILE_ERROR)?.join("call-servers.json");
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => read_private_servers(&path).map(Some),
    }
}

fn read_private_servers(path: &std::path::Path) -> Result<Vec<IceServerSpec>, &'static str> {
    use std::io::Read;
    if !path.is_absolute() || !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(FILE_ERROR);
    }
    if let Some(root) = std::env::var_os("AUTOYOU_TEST_ROOT") {
        let root = std::fs::canonicalize(root).map_err(|_| FILE_ERROR)?;
        if !path.canonicalize().map_err(|_| FILE_ERROR)?.starts_with(root) {
            return Err(FILE_ERROR);
        }
    }
    let file = std::fs::File::open(path).map_err(|_| FILE_ERROR)?;
    let meta = file.metadata().map_err(|_| FILE_ERROR)?;
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
        return Err(FILE_ERROR);
    }
    const LIMIT: u64 = 16 * 1024;
    if !meta.is_file() || meta.len() > LIMIT {
        return Err(FILE_ERROR);
    }
    let mut data = zeroize::Zeroizing::new(Vec::new());
    file.take(LIMIT + 1).read_to_end(&mut data).map_err(|_| FILE_ERROR)?;
    if data.len() > LIMIT as usize {
        return Err(FILE_ERROR);
    }
    decode_servers(&data)
}

/// Accept the WebRTC array returned by providers such as Metered, or a
/// configuration object. Never echo parser input, which can contain passwords.
pub fn decode_servers(bytes: &[u8]) -> Result<Vec<IceServerSpec>, &'static str> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Servers(Vec<Entry>),
        Config {
            #[serde(rename = "iceServers")]
            servers: Vec<Entry>,
        },
    }
    #[derive(Deserialize)]
    struct Entry {
        #[serde(deserialize_with = "urls")]
        urls: Vec<String>,
        #[serde(default)]
        username: String,
        #[serde(default)]
        credential: String,
        #[serde(rename = "credentialType", default)]
        kind: Option<String>,
    }
    fn urls<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Urls {
            Single(String),
            Many(Vec<String>),
        }
        Ok(match Urls::deserialize(d)? {
            Urls::Single(url) => vec![url],
            Urls::Many(v) => v,
        })
    }
    if bytes.len() > 16 * 1024 {
        return Err(FILE_ERROR);
    }
    let entries =
        match serde_json::from_slice(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)).map_err(|_| FILE_ERROR)? {
            List::Servers(servers) | List::Config { servers } => servers,
        };
    let mut servers = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.kind.as_deref().is_some_and(|kind| kind != "password") {
            return Err(FILE_ERROR);
        }
        servers.push(IceServerSpec {
            urls: entry.urls.into_iter().map(|url| url.trim().to_string()).collect(),
            username: entry.username,
            credential: entry.credential,
        });
    }
    if servers.len() > 8 {
        return Err(FILE_ERROR);
    }
    for s in &servers {
        if !(1..=8).contains(&s.urls.len()) || s.username.len() > 512 || s.credential.len() > 2048 {
            return Err(FILE_ERROR);
        }
        for url in &s.urls {
            let parsed = parse_ice_url(url).ok_or(FILE_ERROR)?;
            if parsed.is_turn {
                if s.username.trim().is_empty()
                    || s.credential.trim().is_empty()
                    || s.username.contains(char::is_control)
                    || s.credential.contains(char::is_control)
                {
                    return Err(FILE_ERROR);
                }
            } else if !s.username.is_empty() || !s.credential.is_empty() {
                return Err(FILE_ERROR);
            }
        }
    }
    if serde_json::to_vec(&servers).map_err(|_| FILE_ERROR)?.len() > 16 * 1024 {
        return Err(FILE_ERROR);
    }
    Ok(servers)
}

impl IceServerSpec {
    pub fn stun(url: impl Into<String>) -> Self {
        Self { urls: vec![url.into()], username: String::new(), credential: String::new() }
    }

    pub fn turn(url: impl Into<String>, username: impl Into<String>, credential: impl Into<String>) -> Self {
        Self { urls: vec![url.into()], username: username.into(), credential: credential.into() }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedIceUrl {
    pub is_turn: bool,
    pub host: String,
    pub port: u16,
    pub udp: bool,
}

pub fn parse_ice_url(raw: &str) -> Option<ParsedIceUrl> {
    let trimmed = raw.trim();
    let (is_turn, rest) = if let Some(r) = trimmed.strip_prefix("stun:") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("stuns:") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("turn:") {
        (true, r)
    } else {
        (true, trimmed.strip_prefix("turns:")?)
    };
    let (host_port, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !(query.is_empty() || is_turn && matches!(query, "transport=udp" | "transport=tcp")) {
        return None;
    }
    let udp = query != "transport=tcp";
    let default_port = if trimmed.starts_with("stuns:") || trimmed.starts_with("turns:") { 5349 } else { 3478 };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (h, after) = stripped.split_once(']')?;
        h.parse::<Ipv6Addr>().ok()?;
        let p = if after.is_empty() { default_port } else { after.strip_prefix(':')?.parse().ok()? };
        (h.to_string(), p)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        (h.to_string(), p.parse().ok()?)
    } else {
        (host_port.to_string(), default_port)
    };
    if port == 0
        || host.is_empty()
        || host.len() > 253
        || (!host_port.starts_with('[') && !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    {
        return None;
    }
    Some(ParsedIceUrl { is_turn, host, port, udp })
}

/// Enumerate usable local host IPv4 addresses for ICE host candidates.
/// Skips link-local (169.254.x.x), multicast, and unspecified addresses; skips virtual
/// adapters with no usable LAN/WAN route when possible.
pub fn local_host_ips(loopback_only: bool) -> Vec<IpAddr> {
    if loopback_only {
        return vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // Fast primary outbound IP via non-blocking UDP connect probe (sends 0 packets).
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("1.1.1.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
        && is_usable_host_ip(addr.ip())
        && seen.insert(addr.ip())
    {
        out.push(addr.ip());
    }

    if let Ok(ifas) = local_ip_address::list_afinet_netifas() {
        for (name, ip) in ifas {
            let lower = name.to_ascii_lowercase();
            // Skip common virtual-only bridge adapters that stall STUN on Windows/WSL/Docker/macOS.
            if lower.contains("vethernet")
                || lower.contains("hyper-v")
                || lower.starts_with("docker")
                || lower.starts_with("br-")
                || lower.starts_with("bridge")
                || lower.starts_with("vmnet")
            {
                continue;
            }
            if is_usable_host_ip(ip) && seen.insert(ip) {
                out.push(ip);
            }
        }
    }

    if out.is_empty() {
        out.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    out
}

fn is_usable_host_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() && !v4.is_multicast(),
        IpAddr::V6(_) => false, // Prefer IPv4 host candidates for fastest cross-NAT parity
    }
}

fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    SystemRandom::new().fill(&mut tx).expect("OS CSPRNG unavailable");
    tx
}

fn build_stun_message(msg_type: u16, tx_id: &[u8; 12], attrs: &[(u16, Vec<u8>)], integrity_key: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, val) in attrs {
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&(val.len() as u16).to_be_bytes());
        body.extend_from_slice(val);
        let pad = (4 - (val.len() % 4)) % 4;
        body.resize(body.len() + pad, 0);
    }

    let length_with_mi = body.len() + if integrity_key.is_some() { 24 } else { 0 };
    let mut pkt = Vec::with_capacity(20 + length_with_mi);
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&(length_with_mi as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(tx_id);
    pkt.extend_from_slice(&body);

    if let Some(key) = integrity_key {
        let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1");
        mac.update(&pkt);
        let digest = mac.finalize().into_bytes();
        pkt.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        pkt.extend_from_slice(&20u16.to_be_bytes());
        pkt.extend_from_slice(&digest);
    }
    pkt
}

#[derive(Debug)]
struct StunMessage {
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: Vec<(u16, Vec<u8>)>,
}

fn parse_stun_message(buf: &[u8]) -> Option<StunMessage> {
    if buf.len() < 20 {
        return None;
    }
    // Top 2 bits of STUN packets are always 00.
    if (buf[0] & 0xC0) != 0 {
        return None;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if 20 + msg_len > buf.len() {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);
    let mut attrs = Vec::new();
    let mut off = 20;
    let end = 20 + msg_len;
    while off + 4 <= end {
        let kind = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + len > end {
            break;
        }
        attrs.push((kind, buf[off..off + len].to_vec()));
        off += len;
        let pad = (4 - (len % 4)) % 4;
        off = (off + pad).min(end);
    }
    Some(StunMessage { msg_type, tx_id, attrs })
}

fn parse_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    if family == 0x01 && val.len() >= 8 {
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = Ipv4Addr::new(val[4] ^ cookie[0], val[5] ^ cookie[1], val[6] ^ cookie[2], val[7] ^ cookie[3]);
        Some(SocketAddr::new(IpAddr::V4(ip), xport))
    } else if family == 0x02 && val.len() >= 20 {
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..16].copy_from_slice(tx_id);
        let mut octets = [0u8; 16];
        for i in 0..16 {
            octets[i] = val[4 + i] ^ mask[i];
        }
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), xport))
    } else {
        None
    }
}

fn parse_mapped_addr(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);
    if family == 0x01 { Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(val[4], val[5], val[6], val[7])), port)) } else { None }
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let o = v4.octets();
            vec![0, 0x01, (xport >> 8) as u8, xport as u8, o[0] ^ cookie[0], o[1] ^ cookie[1], o[2] ^ cookie[2], o[3] ^ cookie[3]]
        }
        IpAddr::V6(v6) => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let o = v6.octets();
            let mut out = Vec::with_capacity(20);
            out.extend_from_slice(&[0, 0x02, (xport >> 8) as u8, xport as u8]);
            for i in 0..16 {
                out.push(o[i] ^ mask[i]);
            }
            out
        }
    }
}

/// Discover our public server-reflexive address from a STUN server over an existing UDP socket.
pub async fn stun_discover_srflx(socket: &UdpSocket, stun_url: &str, timeout: Duration) -> Option<SocketAddr> {
    stun_discover_srflx_with_policy(socket, stun_url, timeout, false).await
}

/// Like [`stun_discover_srflx`], optionally refusing non-public IP destinations (for peer-supplied URLs).
pub async fn stun_discover_srflx_with_policy(
    socket: &UdpSocket,
    stun_url: &str,
    timeout: Duration,
    public_only: bool,
) -> Option<SocketAddr> {
    let parsed = parse_ice_url(stun_url)?;
    if parsed.is_turn || !stun_url.trim().starts_with("stun:") {
        return None;
    }
    let target = resolve_ipv4(&parsed.host, parsed.port, timeout, public_only).await?;
    let tx_id = random_tx_id();
    let req = build_stun_message(STUN_BINDING_REQUEST, &tx_id, &[], None);
    socket.send_to(&req, target).await.ok()?;

    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Ok((n, _from))) = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await else {
            break;
        };
        let Some(msg) = parse_stun_message(&buf[..n]) else { continue };
        if msg.msg_type != STUN_BINDING_SUCCESS || msg.tx_id != tx_id {
            continue;
        }
        for (k, v) in &msg.attrs {
            if *k == ATTR_XOR_MAPPED_ADDRESS
                && let Some(addr) = parse_xor_addr(v, &tx_id)
            {
                return Some(addr);
            }
        }
        for (k, v) in &msg.attrs {
            if *k == ATTR_MAPPED_ADDRESS
                && let Some(addr) = parse_mapped_addr(v)
            {
                return Some(addr);
            }
        }
    }
    None
}

mod turn_stream;
use turn_stream::RelayStream;

/// Active TURN allocation. The relayed peer traffic is UDP even when the
/// connection to the relay itself uses a TCP or TLS stream.
pub struct TurnAllocation {
    stream: Option<RelayStream>,
    pub server_addr: SocketAddr,
    pub relayed_addr: SocketAddr,
    pub srflx_addr: Option<SocketAddr>,
    username: String,
    realm: String,
    nonce: String,
    key: Zeroizing<[u8; 16]>,
    permitted: HashSet<IpAddr>,
}

impl TurnAllocation {
    /// Allocate a TURN UDP relay address using long-term credentials (RFC 5766 §6).
    pub async fn allocate(
        socket: &UdpSocket,
        turn_url: &str,
        username: &str,
        credential: &str,
        timeout: Duration,
    ) -> Option<Self> {
        Self::allocate_with_policy(socket, turn_url, username, credential, timeout, false).await
    }

    /// Like [`TurnAllocation::allocate`], optionally refusing non-public IP destinations.
    pub async fn allocate_with_policy(
        socket: &UdpSocket,
        turn_url: &str,
        username: &str,
        credential: &str,
        timeout: Duration,
        public_only: bool,
    ) -> Option<Self> {
        let parsed = parse_ice_url(turn_url)?;
        let secure = turn_url.trim().starts_with("turns:");
        if !parsed.is_turn || secure && turn_url.contains("transport=udp") || username.is_empty() || credential.is_empty() {
            return None;
        }
        let server_addr = resolve_ipv4(&parsed.host, parsed.port, timeout, public_only).await?;

        let mut stream = if secure || !parsed.udp {
            Some(tokio::time::timeout(timeout, RelayStream::connect(server_addr, &parsed.host, secure)).await.ok()??)
        } else {
            None
        };
        // Step 1: Unauthenticated Allocate to obtain REALM and NONCE (401 Unauthorized).
        let tx1 = random_tx_id();
        let req1 = build_stun_message(TURN_ALLOCATE_REQUEST, &tx1, &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])], None);
        turn_stream::send(socket, server_addr, stream.as_ref(), &req1).await?;

        let mut buf = [0u8; 2048];
        let mut realm = String::new();
        let mut nonce = String::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(remaining, turn_stream::receive(socket, server_addr, stream.as_mut(), &mut buf))
                .await
                .ok()??;
            let Some(msg) = parse_stun_message(&buf[..n]) else { continue };
            if msg.tx_id != tx1 {
                continue;
            }
            if msg.msg_type == TURN_ALLOCATE_ERROR {
                for (k, v) in &msg.attrs {
                    match *k {
                        ATTR_REALM => realm = String::from_utf8_lossy(v).into_owned(),
                        ATTR_NONCE => nonce = String::from_utf8_lossy(v).into_owned(),
                        ATTR_ERROR_CODE => {}
                        _ => {}
                    }
                }
                break;
            }
        }
        if realm.is_empty() || nonce.is_empty() {
            return None;
        }

        // Step 2: Authenticated Allocate with key = MD5(username:realm:credential).
        let key = md5(format!("{username}:{realm}:{credential}").as_bytes());
        let tx2 = random_tx_id();
        let req2 = build_stun_message(
            TURN_ALLOCATE_REQUEST,
            &tx2,
            &[
                (ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0]),
                (ATTR_USERNAME, username.as_bytes().to_vec()),
                (ATTR_REALM, realm.as_bytes().to_vec()),
                (ATTR_NONCE, nonce.as_bytes().to_vec()),
            ],
            Some(&key),
        );
        turn_stream::send(socket, server_addr, stream.as_ref(), &req2).await?;

        let deadline2 = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline2 {
            let remaining = deadline2.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(remaining, turn_stream::receive(socket, server_addr, stream.as_mut(), &mut buf))
                .await
                .ok()??;
            let Some(msg) = parse_stun_message(&buf[..n]) else { continue };
            if msg.tx_id != tx2 {
                continue;
            }
            if msg.msg_type != TURN_ALLOCATE_SUCCESS {
                return None;
            }
            let mut relayed_addr = None;
            let mut srflx_addr = None;
            for (k, v) in &msg.attrs {
                if *k == ATTR_XOR_RELAYED_ADDRESS {
                    relayed_addr = parse_xor_addr(v, &tx2);
                } else if *k == ATTR_XOR_MAPPED_ADDRESS {
                    srflx_addr = parse_xor_addr(v, &tx2);
                }
            }
            let relayed_addr = relayed_addr?;
            return Some(Self {
                server_addr,
                relayed_addr,
                srflx_addr: if stream.is_none() { srflx_addr } else { None },
                stream,
                username: username.to_string(),
                realm,
                nonce,
                key: Zeroizing::new(key),
                permitted: HashSet::new(),
            });
        }
        None
    }

    pub(crate) fn route_stream(&mut self, tx: tokio::sync::mpsc::Sender<(SocketAddr, Vec<u8>)>) {
        if let Some(stream) = &mut self.stream {
            stream.route(self.relayed_addr, tx);
        }
    }
    pub(crate) fn matches_source(&self, source: SocketAddr, stream: bool) -> bool {
        if stream {
            self.stream.is_some() && self.relayed_addr == source
        } else {
            self.stream.is_none() && self.server_addr == source
        }
    }
    pub(crate) async fn transmit(&self, socket: &UdpSocket, data: &[u8]) {
        let _ = turn_stream::send(socket, self.server_addr, self.stream.as_ref(), data).await;
    }

    /// Build a `CreatePermission` request for a remote peer IP if not yet installed.
    pub fn maybe_create_permission(&mut self, peer: SocketAddr) -> Option<Vec<u8>> {
        if !self.permitted.insert(peer.ip()) {
            return None;
        }
        Some(self.permission(peer.ip()))
    }

    // TURN allocations and permissions expire independently (RFC 8656 section 9).
    pub(crate) fn renew_permissions(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.permitted.iter().map(|ip| self.permission(*ip))
    }

    fn permission(&self, ip: IpAddr) -> Vec<u8> {
        let tx = random_tx_id();
        let xpeer = encode_xor_addr(SocketAddr::new(ip, 0), &tx);
        build_stun_message(
            TURN_CREATE_PERM_REQUEST,
            &tx,
            &[
                (ATTR_XOR_PEER_ADDRESS, xpeer),
                (ATTR_USERNAME, self.username.as_bytes().to_vec()),
                (ATTR_REALM, self.realm.as_bytes().to_vec()),
                (ATTR_NONCE, self.nonce.as_bytes().to_vec()),
            ],
            Some(self.key.as_slice()),
        )
    }

    /// Wrap an outbound payload in a TURN Send Indication directed to `peer`.
    pub fn wrap_send(&self, peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let tx = random_tx_id();
        let xpeer = encode_xor_addr(peer, &tx);
        build_stun_message(TURN_SEND_INDICATION, &tx, &[(ATTR_XOR_PEER_ADDRESS, xpeer), (ATTR_DATA, payload.to_vec())], None)
    }

    /// Build a periodic TURN Refresh request to keep the allocation alive.
    pub fn build_refresh(&self) -> Vec<u8> {
        let tx = random_tx_id();
        build_stun_message(
            TURN_REFRESH_REQUEST,
            &tx,
            &[
                (ATTR_USERNAME, self.username.as_bytes().to_vec()),
                (ATTR_REALM, self.realm.as_bytes().to_vec()),
                (ATTR_NONCE, self.nonce.as_bytes().to_vec()),
            ],
            Some(self.key.as_slice()),
        )
    }

    /// If `packet` from `self.server_addr` is a TURN Data Indication, unwrap `(peer_addr, inner_payload)`.
    pub fn unwrap_data_indication(packet: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        let msg = parse_stun_message(packet)?;
        if msg.msg_type != TURN_DATA_INDICATION {
            return None;
        }
        let mut peer = None;
        let mut data = None;
        for (k, v) in msg.attrs {
            if k == ATTR_XOR_PEER_ADDRESS {
                peer = parse_xor_addr(&v, &msg.tx_id);
            } else if k == ATTR_DATA {
                data = Some(v);
            }
        }
        peer.zip(data)
    }
}

/// True when `ip` is globally routable (not loopback, LAN, link-local, CGNAT, or reserved).
pub fn is_public_ice_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ice_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            if seg[..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
                let v4 = Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                return is_public_ice_ip(IpAddr::V4(v4));
            }
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                if seg[2..6] == [0; 4] {
                    let v4 = Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                    return is_public_ice_ip(IpAddr::V4(v4));
                }
                return false;
            }
            if seg[0] == 0x2002 {
                let v4 = Ipv4Addr::new((seg[1] >> 8) as u8, seg[1] as u8, (seg[2] >> 8) as u8, seg[2] as u8);
                return is_public_ice_ip(IpAddr::V4(v4));
            }
            let first = seg[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first & 0xffc0) == 0xfec0
                || (first == 0x0100 && seg[1..4] == [0; 3])
                || (first == 0x2001 && seg[1] == 0x0000)
                || (first == 0x2001 && seg[1] == 0x0db8))
        }
    }
}

/// True when `url` is a syntactically valid STUN/TURN URL that does not name loopback or a private IP literal.
pub fn is_public_ice_url(url: &str) -> bool {
    if url.len() > 256 {
        return false;
    }
    let Some(parsed) = parse_ice_url(url) else {
        return false;
    };
    let host = parsed.host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_public_ice_ip(ip);
    }
    true
}

async fn resolve_ipv4(host: &str, port: u16, timeout: Duration, public_only: bool) -> Option<SocketAddr> {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if public_only && !is_public_ice_ip(ip) {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }
    if public_only {
        let lower = bare.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
            return None;
        }
    }
    let resolved = tokio::time::timeout(timeout, lookup_host((bare, port))).await.ok()?.ok()?;
    let mut fallback = None;
    for addr in resolved {
        if public_only && !is_public_ice_ip(addr.ip()) {
            continue;
        }
        if addr.is_ipv4() {
            return Some(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback
}

/// Pure-Rust RFC 1321 MD5 (used solely for RFC 5389/5766 TURN long-term credential key derivation).
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4,
        11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af,
        0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
        0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97,
        0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_md5_vectors() {
        let hex = |b: [u8; 16]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(md5(b"message digest")), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(hex(md5(b"abcdefghijklmnopqrstuvwxyz")), "c3fcd3d76192e4007dfb496cca67e13b");
    }

    #[test]
    fn private_helpers_validate_credentials_and_never_log_them() {
        let good = br#"[{"urls":["stun:example.org"]},{"urls":["turn:example.org:3478?transport=udp","turns:example.org:443?transport=tcp"],"username":"fixture-user","credential":"fixture-pass"}]"#;
        let list = decode_servers(good).unwrap();
        assert_eq!(list.len(), 2);
        assert!(!format!("{list:?}").contains("fixture"));
        assert!(decode_servers(b"[]").unwrap().is_empty());
        for invalid in
            [r#"[{"urls":["turn:example.org"]}]"#, r#"[{"urls":["stun:example.org"],"credential":"fixture-pass"}]"#, "bad"]
        {
            assert_eq!(decode_servers(invalid.as_bytes()).unwrap_err(), FILE_ERROR);
        }
        for bad in
            ["stun:user@server", "turn:host:bad", "stun:example.org:0", "turn:host?password=x", "turn:[::1]more", "stun://host"]
        {
            assert!(parse_ice_url(bad).is_none());
        }
    }

    #[test]
    fn parses_stun_and_turn_urls() {
        let s = parse_ice_url("stun:stun.l.google.com:19302").unwrap();
        assert!(!s.is_turn && s.host == "stun.l.google.com" && s.port == 19302);
        let t = parse_ice_url("turn:relay.example.com:3478?transport=udp").unwrap();
        assert!(t.is_turn && t.udp && t.port == 3478);
    }

    #[test]
    fn peer_ice_url_filter_blocks_loopback_and_private_destinations() {
        for bad in [
            "stun:127.0.0.1:3478",
            "stun:localhost:3478",
            "turn:10.0.0.1:3478",
            "turn:192.168.1.5:3478",
            "turns:[::1]:443",
            "stun:[fc00::1]:3478",
            "stun:[64:ff9b:1::1.1.1.1]:3478",
        ] {
            assert!(!is_public_ice_url(bad), "{bad}");
        }
        assert!(is_public_ice_url("stun:stun.example.org:3478"));
        assert!(is_public_ice_url("turns:1.1.1.1:443?transport=tcp"));
    }
}
