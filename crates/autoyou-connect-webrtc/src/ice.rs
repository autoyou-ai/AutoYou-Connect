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
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceServerSpec {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential: String,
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
    let udp = !query.to_ascii_lowercase().contains("transport=tcp");
    let default_port = if trimmed.starts_with("stuns:") || trimmed.starts_with("turns:") { 5349 } else { 3478 };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (h, after) = stripped.split_once(']')?;
        let p = after.strip_prefix(':').and_then(|s| s.parse().ok()).unwrap_or(default_port);
        (h.to_string(), p)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        (h.to_string(), p.parse().ok().unwrap_or(default_port))
    } else {
        (host_port.to_string(), default_port)
    };
    if host.is_empty() {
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
    let _ = SystemRandom::new().fill(&mut tx);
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
    let parsed = parse_ice_url(stun_url)?;
    if parsed.is_turn {
        return None;
    }
    let target = resolve_ipv4(&parsed.host, parsed.port, timeout).await?;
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

/// Active RFC 5766 TURN UDP allocation sharing a peer's UDP socket.
#[derive(Debug, Clone)]
pub struct TurnAllocation {
    pub server_addr: SocketAddr,
    pub relayed_addr: SocketAddr,
    pub srflx_addr: Option<SocketAddr>,
    username: String,
    realm: String,
    nonce: String,
    key: [u8; 16],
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
        let parsed = parse_ice_url(turn_url)?;
        if !parsed.is_turn || !parsed.udp || username.is_empty() || credential.is_empty() {
            return None;
        }
        let server_addr = resolve_ipv4(&parsed.host, parsed.port, timeout).await?;

        // Step 1: Unauthenticated Allocate to obtain REALM and NONCE (401 Unauthorized).
        let tx1 = random_tx_id();
        let req1 = build_stun_message(TURN_ALLOCATE_REQUEST, &tx1, &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])], None);
        socket.send_to(&req1, server_addr).await.ok()?;

        let mut buf = [0u8; 2048];
        let mut realm = String::new();
        let mut nonce = String::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok((n, _))) = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await else {
                return None;
            };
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
        socket.send_to(&req2, server_addr).await.ok()?;

        let deadline2 = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline2 {
            let remaining = deadline2.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok((n, _))) = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await else {
                return None;
            };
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
                srflx_addr,
                username: username.to_string(),
                realm,
                nonce,
                key,
                permitted: HashSet::new(),
            });
        }
        None
    }

    /// Build a `CreatePermission` request for a remote peer IP if not yet installed.
    pub fn maybe_create_permission(&mut self, peer: SocketAddr) -> Option<Vec<u8>> {
        if !self.permitted.insert(peer.ip()) {
            return None;
        }
        let tx = random_tx_id();
        let xpeer = encode_xor_addr(SocketAddr::new(peer.ip(), 0), &tx);
        Some(build_stun_message(
            TURN_CREATE_PERM_REQUEST,
            &tx,
            &[
                (ATTR_XOR_PEER_ADDRESS, xpeer),
                (ATTR_USERNAME, self.username.as_bytes().to_vec()),
                (ATTR_REALM, self.realm.as_bytes().to_vec()),
                (ATTR_NONCE, self.nonce.as_bytes().to_vec()),
            ],
            Some(&self.key),
        ))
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
            Some(&self.key),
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

async fn resolve_ipv4(host: &str, port: u16, timeout: Duration) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let resolved = tokio::time::timeout(timeout, lookup_host((host, port))).await.ok()?.ok()?;
    let mut fallback = None;
    for addr in resolved {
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
    fn parses_stun_and_turn_urls() {
        let s = parse_ice_url("stun:stun.l.google.com:19302").unwrap();
        assert!(!s.is_turn && s.host == "stun.l.google.com" && s.port == 19302);
        let t = parse_ice_url("turn:relay.example.com:3478?transport=udp").unwrap();
        assert!(t.is_turn && t.udp && t.port == 3478);
    }
}
