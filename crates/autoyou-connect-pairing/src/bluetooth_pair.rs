// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Bluetooth Pair (Mode 5 — BLE GATT) for both **Client** and **Host (Server)** roles.
//!
//! Byte-compatible with `AutoYou-Server/shared/bluetooth_pairing_protocol.py`,
//! `AutoYou-Server/shared/bluetooth_pairing_service.py`, and
//! `clients/desktop_runtime/bluetooth_pairing_client.py`:
//! - Service UUID: `7f6b1d20-8f3d-4f1f-9e7a-4d4e2d3b0a01`
//! - RX UUID:      `7f6b1d21-8f3d-4f1f-9e7a-4d4e2d3b0a01` (Write / WriteWithoutResponse)
//! - TX UUID:      `7f6b1d22-8f3d-4f1f-9e7a-4d4e2d3b0a01` (Read / Notify)
//! - Status UUID:  `7f6b1d23-8f3d-4f1f-9e7a-4d4e2d3b0a01` (Read)
//! - Compact JSON frames (sorted keys `c,i,k,m,n,p,v`, `160`-byte chunks, `512 KiB` max)
//! - Target identity pinning (`server_name` + `server_identity_key`)
//! - Native cross-platform BLE GATT central (`btleplug`: WinRT / CoreBluetooth / BlueZ)
//! - Native cross-platform BLE GATT peripheral (`ble-peripheral-rust`: WinRT / CoreBluetooth / BlueZ)
//! - Deterministic in-memory transport (`MemoryBleBus`) for CI and integration tests.

use crate::autopair::{AutoPairClient, AutoPairClientResult, AutoPairHost, AutoPairSecurityMode, SecurityTier};
use autoyou_connect_webrtc::RtcPeerConfig;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ble_peripheral_rust::gatt::{
    characteristic::Characteristic as BleGattChar,
    peripheral_event::{PeripheralEvent, ReadRequestResponse, RequestResponse, WriteRequestResponse},
    properties::{AttributePermission, CharacteristicProperty},
    service::Service as BleGattService,
};
use ble_peripheral_rust::{Peripheral as BlePeripheral, PeripheralImpl as _};
use btleplug::api::{Central, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::Manager as BleManager;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

pub const PROTOCOL_VERSION: u32 = 1;

pub const AUTOYOU_BLUETOOTH_PAIR_SERVICE_UUID: &str = "7f6b1d20-8f3d-4f1f-9e7a-4d4e2d3b0a01";
pub const AUTOYOU_BLUETOOTH_PAIR_RX_UUID: &str = "7f6b1d21-8f3d-4f1f-9e7a-4d4e2d3b0a01";
pub const AUTOYOU_BLUETOOTH_PAIR_TX_UUID: &str = "7f6b1d22-8f3d-4f1f-9e7a-4d4e2d3b0a01";
pub const AUTOYOU_BLUETOOTH_PAIR_STATUS_UUID: &str = "7f6b1d23-8f3d-4f1f-9e7a-4d4e2d3b0a01";

pub const KIND_AUTOPAIR_REQUEST: &str = "autopair_request";
pub const KIND_AUTOPAIR_RESPONSE: &str = "autopair_response";
pub const KIND_ERROR: &str = "error";

pub const DEFAULT_FRAME_PAYLOAD_BYTES: usize = 160;
pub const MAX_MESSAGE_BYTES: usize = 512 * 1024;

pub fn service_uuid() -> Uuid {
    Uuid::parse_str(AUTOYOU_BLUETOOTH_PAIR_SERVICE_UUID).expect("valid static UUID")
}
pub fn rx_uuid() -> Uuid {
    Uuid::parse_str(AUTOYOU_BLUETOOTH_PAIR_RX_UUID).expect("valid static UUID")
}
pub fn tx_uuid() -> Uuid {
    Uuid::parse_str(AUTOYOU_BLUETOOTH_PAIR_TX_UUID).expect("valid static UUID")
}
pub fn status_uuid() -> Uuid {
    Uuid::parse_str(AUTOYOU_BLUETOOTH_PAIR_STATUS_UUID).expect("valid static UUID")
}

// ===========================================================================
// Protocol Framing (byte-identical to `shared/bluetooth_pairing_protocol.py`)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluetoothPairFrame {
    pub protocol_version: u32,
    pub message_id: String,
    pub client_id: String,
    pub kind: String,
    pub index: usize,
    pub total: usize,
    pub payload: Vec<u8>,
}

impl BluetoothPairFrame {
    /// Serialize as compact sorted-key JSON (`c, i, k, m, n, p, v`), matching Python `json.dumps(..., separators=(",", ":"), sort_keys=True)`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        if self.total == 0 || self.index >= self.total {
            return Err("invalid Bluetooth Pair frame index/total".into());
        }
        let mut map = BTreeMap::<&str, Value>::new();
        map.insert("c", json!(self.client_id));
        map.insert("i", json!(self.index));
        map.insert("k", json!(self.kind));
        map.insert("m", json!(self.message_id));
        map.insert("n", json!(self.total));
        map.insert("p", json!(URL_SAFE_NO_PAD.encode(&self.payload)));
        map.insert("v", json!(self.protocol_version));
        serde_json::to_vec(&map).map_err(|e| e.to_string())
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let data: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid BLE frame JSON: {e}"))?;
        let version = data.get("v").and_then(Value::as_u64).unwrap_or(0) as u32;
        if version != PROTOCOL_VERSION {
            return Err(format!("unsupported Bluetooth Pair protocol version: {version}"));
        }
        let message_id = data.get("m").and_then(Value::as_str).unwrap_or_default().trim().to_string();
        let client_id = data.get("c").and_then(Value::as_str).unwrap_or_default().trim().to_string();
        let kind = data.get("k").and_then(Value::as_str).unwrap_or_default().trim().to_string();
        let index = data.get("i").and_then(Value::as_u64).ok_or_else(|| "missing index".to_string())? as usize;
        let total = data.get("n").and_then(Value::as_u64).ok_or_else(|| "missing total".to_string())? as usize;
        let p_b64 = data.get("p").and_then(Value::as_str).unwrap_or_default().trim().trim_end_matches('=');
        let payload = URL_SAFE_NO_PAD.decode(p_b64).map_err(|_| "invalid base64url payload".to_string())?;
        if message_id.is_empty() || client_id.is_empty() || kind.is_empty() || total == 0 || index >= total {
            return Err("Bluetooth Pair frame has missing/invalid fields".into());
        }
        Ok(Self { protocol_version: version, message_id, client_id, kind, index, total, payload })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluetoothPairMessage {
    pub message_id: String,
    pub client_id: String,
    pub kind: String,
    pub payload: Vec<u8>,
}

impl BluetoothPairMessage {
    pub fn text(&self) -> Result<String, String> {
        String::from_utf8(self.payload.clone()).map_err(|_| "BLE message payload was not UTF-8".to_string())
    }
}

/// Split a payload into BLE-safe JSON frames (`DEFAULT_FRAME_PAYLOAD_BYTES = 160`).
pub fn chunk_message(
    payload: &[u8],
    client_id: &str,
    kind: &str,
    message_id: Option<&str>,
    max_payload_bytes: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let cid = client_id.trim();
    let k = kind.trim();
    if cid.is_empty() || k.is_empty() || max_payload_bytes == 0 {
        return Err("invalid chunk_message parameters".into());
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err("Bluetooth Pair message exceeds 512 KiB limit".into());
    }
    let mid = message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let chunks: Vec<&[u8]> = if payload.is_empty() { vec![&[]] } else { payload.chunks(max_payload_bytes).collect() };
    let total = chunks.len();
    let mut frames = Vec::with_capacity(total);
    for (index, slice) in chunks.into_iter().enumerate() {
        let f = BluetoothPairFrame {
            protocol_version: PROTOCOL_VERSION,
            message_id: mid.clone(),
            client_id: cid.to_string(),
            kind: k.to_string(),
            index,
            total,
            payload: slice.to_vec(),
        };
        frames.push(f.to_bytes()?);
    }
    Ok(frames)
}

/// Splits arbitrary or concatenated BLE write chunks into complete JSON object slices,
/// matching `BluetoothPairFrameStream` in `shared/bluetooth_pairing_protocol.py`.
#[derive(Default)]
pub struct BluetoothPairFrameStream {
    buf: Vec<u8>,
}

impl BluetoothPairFrameStream {
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if self.buf.len() + chunk.len() > MAX_MESSAGE_BYTES * 2 {
            self.buf.clear();
            return Err("Bluetooth Pair frame stream buffer overflow".into());
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            // Skip leading whitespace before `{`.
            let Some(start) = self.buf.iter().position(|b| !b.is_ascii_whitespace()) else {
                self.buf.clear();
                break;
            };
            if start > 0 {
                self.buf.drain(..start);
            }
            if self.buf.first() != Some(&b'{') {
                self.buf.clear();
                return Err("corrupt Bluetooth Pair stream: expected JSON object".into());
            }
            let mut depth = 0i32;
            let mut in_string = false;
            let mut escaped = false;
            let mut end_idx = None;
            for (idx, &b) in self.buf.iter().enumerate() {
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = end_idx {
                let frame_bytes: Vec<u8> = self.buf.drain(..=end).collect();
                out.push(frame_bytes);
            } else {
                break;
            }
        }
        Ok(out)
    }
}

struct PendingBleMsg {
    client_id: String,
    kind: String,
    total: usize,
    parts: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
    started: Instant,
}

#[derive(Default)]
pub struct BluetoothFrameReassembler {
    pending: HashMap<(String, String), PendingBleMsg>,
}

impl BluetoothFrameReassembler {
    pub fn add_frame(&mut self, frame: BluetoothPairFrame) -> Result<Option<BluetoothPairMessage>, String> {
        self.pending.retain(|_, v| v.started.elapsed() < Duration::from_secs(60));
        if frame.total == 1 {
            return Ok(Some(BluetoothPairMessage {
                message_id: frame.message_id,
                client_id: frame.client_id,
                kind: frame.kind,
                payload: frame.payload,
            }));
        }
        let key = (frame.client_id.clone(), frame.message_id.clone());
        let entry = self.pending.entry(key.clone()).or_insert_with(|| PendingBleMsg {
            client_id: frame.client_id.clone(),
            kind: frame.kind.clone(),
            total: frame.total,
            parts: BTreeMap::new(),
            bytes: 0,
            started: Instant::now(),
        });
        if entry.total != frame.total || entry.kind != frame.kind {
            self.pending.remove(&key);
            return Err("conflicting Bluetooth Pair frame metadata".into());
        }
        let prev = entry.parts.get(&frame.index).map(Vec::len).unwrap_or(0);
        let next_bytes = entry.bytes + frame.payload.len().saturating_sub(prev);
        if next_bytes > MAX_MESSAGE_BYTES {
            self.pending.remove(&key);
            return Err("reassembled Bluetooth Pair message exceeds 512 KiB".into());
        }
        entry.bytes = next_bytes;
        entry.parts.insert(frame.index, frame.payload);
        if entry.parts.len() < entry.total {
            return Ok(None);
        }
        let done = self.pending.remove(&key).unwrap();
        let mut full = Vec::with_capacity(done.bytes);
        for i in 0..done.total {
            if let Some(slice) = done.parts.get(&i) {
                full.extend_from_slice(slice);
            }
        }
        Ok(Some(BluetoothPairMessage { message_id: key.1, client_id: done.client_id, kind: done.kind, payload: full }))
    }
}

// ===========================================================================
// Target Identity Pinning (`state_dir/bluetooth_targets.json`)
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedBluetoothTarget {
    pub address: String,
    pub device_name: String,
    pub server_name: String,
    pub server_identity_key: String,
    pub last_paired_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BluetoothTargetStore {
    pub targets: BTreeMap<String, PinnedBluetoothTarget>,
}

impl BluetoothTargetStore {
    pub fn load(state_dir: &Path) -> Self {
        std::fs::read(state_dir.join("bluetooth_targets.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        autoyou_connect_auth::store::write_atomic(&state_dir.join("bluetooth_targets.json"), &bytes).map_err(|e| e.to_string())
    }

    /// Record target identity on first pair, or reject if a previously pinned identity key changed!
    pub fn verify_or_pin(
        &mut self,
        address: &str,
        device_name: &str,
        server_name: &str,
        server_identity_key: Option<&str>,
    ) -> Result<(), String> {
        let key_norm = address.trim().to_ascii_lowercase();
        let id_key = server_identity_key.map(str::trim).unwrap_or_default();
        if let Some(existing) = self.targets.get(&key_norm)
            && !existing.server_identity_key.is_empty()
            && !id_key.is_empty()
            && existing.server_identity_key != id_key
        {
            return Err(format!(
                "SECURITY: Bluetooth Pair target '{}' presented a different server_identity_key than pinned; refusing connection",
                existing.server_name
            ));
        }
        self.targets.insert(
            key_norm,
            PinnedBluetoothTarget {
                address: address.to_string(),
                device_name: device_name.to_string(),
                server_name: server_name.to_string(),
                server_identity_key: id_key.to_string(),
                last_paired_ms: autoyou_connect_wire::now_ms(),
            },
        );
        Ok(())
    }
}

// ===========================================================================
// Transport Abstraction + Native BLE GATT + Deterministic In-Memory Bus
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredBleTarget {
    pub id: String,
    pub name: String,
    pub rssi: Option<i16>,
    pub status_json: Option<Value>,
}

#[async_trait::async_trait]
pub trait BluetoothTransport: Send + Sync {
    async fn exchange(&self, target_id: &str, client_id: &str, command: &str, timeout: Duration) -> Result<String, String>;
}

/// High-level Bluetooth Pair Client (works over real `btleplug` BLE GATT or `MemoryBleBus`).
pub struct BluetoothPairClient;

impl BluetoothPairClient {
    #[allow(clippy::too_many_arguments)]
    pub async fn pair<T: BluetoothTransport>(
        transport: &T,
        target_id: &str,
        target_name: &str,
        client_id: &str,
        password: &str,
        totp_code: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        rtc_cfg: &RtcPeerConfig,
        pin_store: Option<&mut BluetoothTargetStore>,
        timeout: Duration,
    ) -> Result<AutoPairClientResult, String> {
        let (offer_cmd, pending) = if security_mode.needs_password() && tier == SecurityTier::TierA {
            if password.is_empty() {
                return Err("password is required for Secure / Secure Professional Bluetooth Pair".into());
            }
            let (hello_cmd, hs) = AutoPairClient::start_hello(password, totp_code, None)?;
            let hello_ans = transport.exchange(target_id, client_id, &hello_cmd, timeout).await?;
            AutoPairClient::finish_hello_and_build_offer(&hello_ans, &hs, password, rtc_cfg).await?
        } else {
            AutoPairClient::build_direct_offer(security_mode, password, totp_code, rtc_cfg).await?
        };

        let answer_cmd = transport.exchange(target_id, client_id, &offer_cmd, timeout).await?;
        let res = AutoPairClient::complete_answer(&answer_cmd, pending, "bluetooth_pair", Duration::from_secs(25)).await?;

        if let Some(store) = pin_store
            && let Err(pin_err) =
                store.verify_or_pin(target_id, target_name, &res.server_name, res.server_identity_key.as_deref())
        {
            res.peer.close();
            return Err(pin_err);
        }
        Ok(res)
    }
}

// ---------- Native Cross-Platform BLE GATT Central (`btleplug`) ----------

pub struct BtleplugClient;

impl BtleplugClient {
    /// Scan nearby BLE peripherals advertising AutoYou's Bluetooth Pair GATT service UUID.
    pub async fn scan(scan_duration: Duration) -> Result<Vec<DiscoveredBleTarget>, String> {
        let manager = BleManager::new().await.map_err(|e| format!("Bluetooth unavailable: {e}"))?;
        let adapters = manager.adapters().await.map_err(|e| format!("Bluetooth adapters error: {e}"))?;
        let adapter = adapters.into_iter().next().ok_or_else(|| "no Bluetooth adapter found".to_string())?;
        adapter
            .start_scan(ScanFilter { services: vec![service_uuid()] })
            .await
            .map_err(|e| format!("BLE scan start failed: {e}"))?;
        tokio::time::sleep(scan_duration).await;
        let _ = adapter.stop_scan().await;

        let peripherals = adapter.peripherals().await.map_err(|e| format!("BLE peripherals error: {e}"))?;
        let mut found = Vec::new();
        for p in peripherals {
            let Ok(Some(props)) = p.properties().await else { continue };
            let advertises_service = props.services.contains(&service_uuid());
            let name = props.local_name.clone().or(props.advertisement_name.clone()).unwrap_or_default();
            if !advertises_service && !name.to_ascii_lowercase().contains("autoyou") {
                continue;
            }
            let fallback_name =
                if props.address == btleplug::api::BDAddr::default() { p.id().to_string() } else { props.address.to_string() };
            found.push(DiscoveredBleTarget {
                id: p.id().to_string(),
                name: if name.is_empty() { fallback_name } else { name },
                rssi: props.rssi,
                status_json: None,
            });
        }
        Ok(found)
    }
}

#[async_trait::async_trait]
impl BluetoothTransport for BtleplugClient {
    async fn exchange(&self, target_id: &str, client_id: &str, command: &str, timeout: Duration) -> Result<String, String> {
        let manager = BleManager::new().await.map_err(|e| format!("Bluetooth unavailable: {e}"))?;
        let adapters = manager.adapters().await.map_err(|e| format!("Bluetooth adapters error: {e}"))?;
        let adapter = adapters.into_iter().next().ok_or_else(|| "no Bluetooth adapter found".to_string())?;
        adapter
            .start_scan(ScanFilter { services: vec![service_uuid()] })
            .await
            .map_err(|e| format!("BLE scan start failed: {e}"))?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = adapter.stop_scan().await;

        let peripherals = adapter.peripherals().await.map_err(|e| e.to_string())?;
        let mut chosen = None;
        for p in peripherals {
            if p.id().to_string().eq_ignore_ascii_case(target_id) {
                chosen = Some(p);
                break;
            }
            if let Ok(Some(props)) = p.properties().await
                && (props.address.to_string().eq_ignore_ascii_case(target_id)
                    || props.local_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(target_id)))
            {
                chosen = Some(p);
                break;
            }
        }
        let peripheral = chosen.ok_or_else(|| format!("Bluetooth Pair target '{target_id}' not found nearby"))?;
        if !peripheral.is_connected().await.unwrap_or(false) {
            peripheral.connect().await.map_err(|e| format!("BLE connect failed: {e}"))?;
        }
        peripheral.discover_services().await.map_err(|e| format!("BLE service discovery failed: {e}"))?;
        let chars = peripheral.characteristics();
        let rx_char = chars
            .iter()
            .find(|c| c.uuid == rx_uuid())
            .cloned()
            .ok_or_else(|| "target is missing AutoYou BLE RX characteristic".to_string())?;
        let tx_char = chars
            .iter()
            .find(|c| c.uuid == tx_uuid())
            .cloned()
            .ok_or_else(|| "target is missing AutoYou BLE TX characteristic".to_string())?;

        peripheral.subscribe(&tx_char).await.map_err(|e| format!("BLE subscribe failed: {e}"))?;
        let mut notifications = peripheral.notifications().await.map_err(|e| format!("BLE notifications error: {e}"))?;

        let msg_id = uuid::Uuid::new_v4().simple().to_string();
        let frames =
            chunk_message(command.as_bytes(), client_id, KIND_AUTOPAIR_REQUEST, Some(&msg_id), DEFAULT_FRAME_PAYLOAD_BYTES)?;
        let write_type = preferred_write_type(rx_char.properties);
        for f in frames {
            peripheral.write(&rx_char, &f, write_type).await.map_err(|e| format!("BLE write failed: {e}"))?;
            tokio::time::sleep(Duration::from_millis(12)).await;
        }

        let mut stream = BluetoothPairFrameStream::default();
        let mut reassembler = BluetoothFrameReassembler::default();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let next = tokio::time::timeout(remaining, notifications.next()).await;
            let Ok(Some(notif)) = next else { break };
            if notif.uuid != tx_uuid() {
                continue;
            }
            for raw_obj in stream.feed(&notif.value)? {
                let frame = BluetoothPairFrame::from_bytes(&raw_obj)?;
                if frame.client_id != client_id {
                    continue;
                }
                if let Some(full) = reassembler.add_frame(frame)? {
                    let _ = peripheral.unsubscribe(&tx_char).await;
                    let _ = peripheral.disconnect().await;
                    let text = full.text()?;
                    if full.kind == KIND_ERROR {
                        return Err(format!("Bluetooth Pair host error: {text}"));
                    }
                    return Ok(text);
                }
            }
        }
        let _ = peripheral.disconnect().await;
        Err("timed out waiting for Bluetooth Pair GATT response".into())
    }
}

// ---------- Native Cross-Platform BLE GATT Peripheral Host (`ble-peripheral-rust`) ----------

fn preferred_write_type(props: btleplug::api::CharPropFlags) -> WriteType {
    // Prefer WriteWithResponse (ATT Long Write) so ~280-byte JSON frames are
    // never silently truncated or dropped on macOS CoreBluetooth when
    // maximumWriteValueLengthForType(.withoutResponse) is below the frame size.
    if props.contains(btleplug::api::CharPropFlags::WRITE) { WriteType::WithResponse } else { WriteType::WithoutResponse }
}

struct ActiveBleHost {
    generation: u64,
    autopair_host: Arc<AutoPairHost>,
    status_payload: Vec<u8>,
}

enum BleCtrlCmd {
    Start { advertise_name: String, reply: oneshot::Sender<Result<(), String>> },
    Stop { generation: u64 },
}

struct BlePeripheralRuntime {
    active: Arc<Mutex<Option<ActiveBleHost>>>,
    cmd_tx: mpsc::Sender<BleCtrlCmd>,
}

static BLE_RUNTIME: OnceLock<tokio::sync::Mutex<Option<Arc<BlePeripheralRuntime>>>> = OnceLock::new();
static BLE_GENERATION: AtomicU64 = AtomicU64::new(1);

async fn wait_for_peripheral_powered(
    peripheral: &mut BlePeripheral,
    ev_rx: &mut mpsc::Receiver<PeripheralEvent>,
    timeout: Duration,
) -> bool {
    if peripheral.is_powered().await.unwrap_or(false) {
        return true;
    }
    // On macOS CoreBluetooth, CBPeripheralManager starts in CBManagerStateUnknown
    // and fires peripheralManagerDidUpdateState asynchronously moments later.
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining.min(Duration::from_millis(120));
        tokio::select! {
            ev = ev_rx.recv() => {
                match ev {
                    Some(PeripheralEvent::StateUpdate { is_powered: true }) => return true,
                    Some(_) => {}
                    None => break,
                }
            }
            _ = tokio::time::sleep(step) => {
                if peripheral.is_powered().await.unwrap_or(false) {
                    return true;
                }
            }
        }
    }
    peripheral.is_powered().await.unwrap_or(false)
}

async fn get_or_init_ble_runtime() -> Result<Arc<BlePeripheralRuntime>, String> {
    let slot = BLE_RUNTIME.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref()
        && !existing.cmd_tx.is_closed()
    {
        return Ok(existing.clone());
    }

    let (ev_tx, mut ev_rx) = mpsc::channel::<PeripheralEvent>(128);
    let mut peripheral = BlePeripheral::new(ev_tx).await.map_err(|e| format!("BLE peripheral init failed: {e:?}"))?;
    let active: Arc<Mutex<Option<ActiveBleHost>>> = Arc::new(Mutex::new(None));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<BleCtrlCmd>(16);

    let bg_active = active.clone();
    tokio::spawn(async move {
        let mut service_added = false;
        let mut streams: HashMap<String, BluetoothPairFrameStream> = HashMap::new();
        let mut reassembler = BluetoothFrameReassembler::default();
        let mut last_tx_value: Vec<u8> = Vec::new();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);

        let service = BleGattService {
            uuid: service_uuid(),
            primary: true,
            characteristics: vec![
                BleGattChar {
                    uuid: rx_uuid(),
                    properties: vec![CharacteristicProperty::Write, CharacteristicProperty::WriteWithoutResponse],
                    permissions: vec![AttributePermission::Writeable],
                    value: None,
                    descriptors: Vec::new(),
                },
                BleGattChar {
                    uuid: tx_uuid(),
                    properties: vec![CharacteristicProperty::Read, CharacteristicProperty::Notify],
                    permissions: vec![AttributePermission::Readable],
                    value: None,
                    descriptors: Vec::new(),
                },
                BleGattChar {
                    uuid: status_uuid(),
                    properties: vec![CharacteristicProperty::Read],
                    permissions: vec![AttributePermission::Readable],
                    value: None,
                    descriptors: Vec::new(),
                },
            ],
        };

        loop {
            tokio::select! {
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        BleCtrlCmd::Start { advertise_name, reply } => {
                            let res = async {
                                if !wait_for_peripheral_powered(&mut peripheral, &mut ev_rx, Duration::from_secs(5)).await {
                                    return Err("Bluetooth adapter is powered off or does not support GATT peripheral mode".into());
                                }
                                if !service_added {
                                    peripheral.add_service(&service).await.map_err(|e| format!("BLE add_service failed: {e:?}"))?;
                                    service_added = true;
                                }
                                if peripheral.is_advertising().await.unwrap_or(false) {
                                    let _ = peripheral.stop_advertising().await;
                                }
                                streams.clear();
                                reassembler = BluetoothFrameReassembler::default();
                                peripheral
                                    .start_advertising(&advertise_name, &[service_uuid()])
                                    .await
                                    .map_err(|e| format!("BLE start_advertising failed: {e:?}"))?;
                                Ok(())
                            }
                            .await;
                            let _ = reply.send(res);
                        }
                        BleCtrlCmd::Stop { generation } => {
                            // `BlePeripheralHost::stop` has already released the host; stop
                            // advertising unless a newer host has started since.
                            let should_stop = {
                                let mut lock = bg_active.lock().unwrap_or_else(|p| p.into_inner());
                                match lock.as_ref() {
                                    None => true,
                                    Some(a) if a.generation == generation => {
                                        *lock = None;
                                        true
                                    }
                                    Some(_) => false,
                                }
                            };
                            if should_stop {
                                let _ = peripheral.stop_advertising().await;
                                streams.clear();
                                reassembler = BluetoothFrameReassembler::default();
                            }
                        }
                    }
                }
                Some(frame_bytes) = out_rx.recv() => {
                    last_tx_value = frame_bytes.clone();
                    let _ = peripheral.update_characteristic(tx_uuid(), frame_bytes).await;
                }
                Some(ev) = ev_rx.recv() => {
                    match ev {
                        PeripheralEvent::ReadRequest { request, responder, .. } => {
                            let val = if request.characteristic == status_uuid() {
                                bg_active
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .as_ref()
                                    .map(|a| a.status_payload.clone())
                                    .unwrap_or_default()
                            } else if request.characteristic == tx_uuid() {
                                last_tx_value.clone()
                            } else {
                                Vec::new()
                            };
                            let _ = responder.send(ReadRequestResponse { value: val, response: RequestResponse::Success });
                        }
                        PeripheralEvent::WriteRequest { request, value, responder, .. } => {
                            let _ = responder.send(WriteRequestResponse { response: RequestResponse::Success });
                            if request.characteristic != rx_uuid() {
                                continue;
                            }
                            let host_opt = bg_active
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .as_ref()
                                .map(|a| a.autopair_host.clone());
                            let Some(autopair_host) = host_opt else { continue };
                            let st = streams.entry(request.client.clone()).or_default();
                            let Ok(raw_frames) = st.feed(&value) else { continue };
                            for raw_obj in raw_frames {
                                let Ok(frame) = BluetoothPairFrame::from_bytes(&raw_obj) else { continue };
                                if let Ok(Some(msg)) = reassembler.add_frame(frame)
                                    && msg.kind == KIND_AUTOPAIR_REQUEST
                                {
                                    let host = autopair_host.clone();
                                    let out = out_tx.clone();
                                    tokio::spawn(async move {
                                        let cmd = msg.text().unwrap_or_default();
                                        let sender_key = format!("ble:{}", msg.client_id);
                                        let (kind, body) = match host.handle_command(&sender_key, &cmd, "bluetooth_pair", false).await {
                                            Ok(reply) => (KIND_AUTOPAIR_RESPONSE, reply),
                                            Err(err) => (KIND_ERROR, err.to_string()),
                                        };
                                        if let Ok(reply_frames) = chunk_message(
                                            body.as_bytes(),
                                            &msg.client_id,
                                            kind,
                                            Some(&msg.message_id),
                                            DEFAULT_FRAME_PAYLOAD_BYTES,
                                        ) {
                                            for rf in reply_frames {
                                                let _ = out.send(rf).await;
                                                tokio::time::sleep(Duration::from_millis(8)).await;
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        PeripheralEvent::StateUpdate { .. } | PeripheralEvent::CharacteristicSubscriptionUpdate { .. } => {}
                    }
                }
                else => break,
            }
        }
    });

    let rt = Arc::new(BlePeripheralRuntime { active, cmd_tx });
    *guard = Some(rt.clone());
    Ok(rt)
}

/// Native BLE GATT peripheral advertising AutoYou's Bluetooth Pair service on Windows / macOS / Linux!
/// Reuses the process-wide `BlePeripheral` runtime so stop/restart works cleanly on macOS CoreBluetooth
/// (where `ble-peripheral-rust` initializes its peripheral dispatch thread once per process).
pub struct BlePeripheralHost {
    runtime: Arc<BlePeripheralRuntime>,
    generation: u64,
    advertised_name: String,
}

impl BlePeripheralHost {
    pub async fn start(advertise_name: &str, autopair_host: Arc<AutoPairHost>) -> Result<Self, String> {
        let runtime = get_or_init_ble_runtime().await?;
        let generation = BLE_GENERATION.fetch_add(1, Ordering::Relaxed);
        let status_payload = json!({
            "v": PROTOCOL_VERSION,
            "service": AUTOYOU_BLUETOOTH_PAIR_SERVICE_UUID,
            "name": advertise_name,
            "mode": autopair_host.config_snapshot().security_mode.as_str(),
        })
        .to_string()
        .into_bytes();

        {
            let mut lock = runtime.active.lock().unwrap_or_else(|p| p.into_inner());
            *lock = Some(ActiveBleHost { generation, autopair_host, status_payload });
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        runtime
            .cmd_tx
            .send(BleCtrlCmd::Start { advertise_name: advertise_name.to_string(), reply: reply_tx })
            .await
            .map_err(|_| "BLE peripheral runtime stopped".to_string())?;
        if let Err(err) = reply_rx.await.map_err(|_| "BLE peripheral runtime closed".to_string())? {
            let mut lock = runtime.active.lock().unwrap_or_else(|p| p.into_inner());
            if lock.as_ref().is_some_and(|a| a.generation == generation) {
                *lock = None;
            }
            return Err(err);
        }

        Ok(Self { runtime, generation, advertised_name: advertise_name.to_string() })
    }

    pub fn advertised_name(&self) -> &str {
        &self.advertised_name
    }

    /// Stops answering pairing requests at once, then asks the runtime to stop advertising.
    pub fn stop(&self) {
        {
            let mut lock = self.runtime.active.lock().unwrap_or_else(|p| p.into_inner());
            if !lock.as_ref().is_some_and(|a| a.generation == self.generation) {
                return;
            }
            *lock = None;
        }
        let _ = self.runtime.cmd_tx.try_send(BleCtrlCmd::Stop { generation: self.generation });
    }
}

impl Drop for BlePeripheralHost {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------- Deterministic In-Memory BLE GATT Bus (Tests / CI) ----------

/// Full frame-level BLE GATT loopback transport (exercises `chunk_message`,
/// arbitrary MTU splits, `BluetoothPairFrameStream`, and `BluetoothFrameReassembler`!).
pub struct MemoryBleBus {
    host: Arc<AutoPairHost>,
    mtu_split: usize,
}

impl MemoryBleBus {
    pub fn new(host: Arc<AutoPairHost>, mtu_split: usize) -> Self {
        Self { host, mtu_split: mtu_split.max(16) }
    }
}

#[async_trait::async_trait]
impl BluetoothTransport for MemoryBleBus {
    async fn exchange(&self, _target_id: &str, client_id: &str, command: &str, _timeout: Duration) -> Result<String, String> {
        let msg_id = uuid::Uuid::new_v4().simple().to_string();
        let req_frames =
            chunk_message(command.as_bytes(), client_id, KIND_AUTOPAIR_REQUEST, Some(&msg_id), DEFAULT_FRAME_PAYLOAD_BYTES)?;

        // Simulate arbitrary BLE ATT fragmentation + concatenation on host RX!
        let mut rx_stream = BluetoothPairFrameStream::default();
        let mut rx_reassembler = BluetoothFrameReassembler::default();
        let mut assembled_req = None;
        let combined: Vec<u8> = req_frames.into_iter().flatten().collect();
        for att_pkt in combined.chunks(self.mtu_split) {
            for raw_obj in rx_stream.feed(att_pkt)? {
                let frame = BluetoothPairFrame::from_bytes(&raw_obj)?;
                if let Some(msg) = rx_reassembler.add_frame(frame)? {
                    assembled_req = Some(msg);
                }
            }
        }
        let req_msg = assembled_req.ok_or_else(|| "BLE host failed to reassemble request".to_string())?;
        let sender_key = format!("ble:{}", req_msg.client_id);
        let (resp_kind, resp_body) = match self.host.handle_command(&sender_key, &req_msg.text()?, "bluetooth_pair", false).await
        {
            Ok(reply) => (KIND_AUTOPAIR_RESPONSE, reply),
            Err(err) => (KIND_ERROR, err.to_string()),
        };

        // Simulate chunked TX notifications back to central!
        let tx_frames = chunk_message(resp_body.as_bytes(), client_id, resp_kind, Some(&msg_id), DEFAULT_FRAME_PAYLOAD_BYTES)?;
        let mut tx_stream = BluetoothPairFrameStream::default();
        let mut tx_reassembler = BluetoothFrameReassembler::default();
        let tx_combined: Vec<u8> = tx_frames.into_iter().flatten().collect();
        for att_pkt in tx_combined.chunks(self.mtu_split) {
            for raw_obj in tx_stream.feed(att_pkt)? {
                let frame = BluetoothPairFrame::from_bytes(&raw_obj)?;
                if let Some(full) = tx_reassembler.add_frame(frame)? {
                    let txt = full.text()?;
                    if full.kind == KIND_ERROR {
                        return Err(format!("Bluetooth Pair host error: {txt}"));
                    }
                    return Ok(txt);
                }
            }
        }
        Err("BLE central failed to reassemble response".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_frames_match_sorted_json_and_stream_handles_concatenated_splits() {
        let frames = chunk_message(b"hello-ble-world", "cli-1", KIND_AUTOPAIR_REQUEST, Some("mid-1"), 6).unwrap();
        assert_eq!(frames.len(), 3);
        let first_str = std::str::from_utf8(&frames[0]).unwrap();
        assert!(first_str.starts_with(r#"{"c":"cli-1","i":0,"k":"autopair_request","m":"mid-1","n":3,"p":"#));
        assert!(first_str.ends_with(r#","v":1}"#));

        // Feed split across arbitrary 19-byte ATT boundaries
        let mut stream = BluetoothPairFrameStream::default();
        let mut reassembler = BluetoothFrameReassembler::default();
        let concat: Vec<u8> = frames.into_iter().flatten().collect();
        let mut out = None;
        for chunk in concat.chunks(19) {
            for obj in stream.feed(chunk).unwrap() {
                let f = BluetoothPairFrame::from_bytes(&obj).unwrap();
                if let Some(m) = reassembler.add_frame(f).unwrap() {
                    out = Some(m);
                }
            }
        }
        assert_eq!(out.unwrap().text().unwrap(), "hello-ble-world");
    }

    #[test]
    fn target_identity_pinning_rejects_changed_key() {
        let mut store = BluetoothTargetStore::default();
        store.verify_or_pin("AA:BB:CC", "Studio", "Studio Host", Some("key-aaa")).unwrap();
        store.verify_or_pin("aa:bb:cc", "Studio", "Studio Host", Some("key-aaa")).unwrap();
        assert!(store.verify_or_pin("AA:BB:CC", "Studio", "Studio Host", Some("key-evil")).is_err());
    }

    #[test]
    fn prefers_write_with_response_for_corebluetooth_long_writes() {
        use btleplug::api::CharPropFlags;
        assert_eq!(preferred_write_type(CharPropFlags::WRITE | CharPropFlags::WRITE_WITHOUT_RESPONSE), WriteType::WithResponse);
        assert_eq!(preferred_write_type(CharPropFlags::WRITE_WITHOUT_RESPONSE), WriteType::WithoutResponse);
    }
}
