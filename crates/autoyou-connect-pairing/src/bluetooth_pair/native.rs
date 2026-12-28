// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native adapters for Windows, Apple platforms and Linux.
use super::*;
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::{mpsc, oneshot};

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
            if lock.as_ref().is_none_or(|a| a.generation != self.generation) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_write_with_response_for_corebluetooth_long_writes() {
        use btleplug::api::CharPropFlags;
        assert_eq!(preferred_write_type(CharPropFlags::WRITE | CharPropFlags::WRITE_WITHOUT_RESPONSE), WriteType::WithResponse);
        assert_eq!(preferred_write_type(CharPropFlags::WRITE_WITHOUT_RESPONSE), WriteType::WithoutResponse);
    }
}
