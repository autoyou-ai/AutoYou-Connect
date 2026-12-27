// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust AutoYou pairing protocol suite (Client + Host/Server) over DTLS 1.3 WebRTC:
//!
//! - [`cpace`]: `cpace1` Ristretto255 + BLAKE2b + XChaCha20-Poly1305 balanced PAKE (Tier A)
//! - [`pake`]: `pake1` PBKDF2-HMAC-SHA256 600k + X25519 + AES-256-GCM + HKDF (Tier B, v2 sealed TOTP)
//! - [`autopair`]: Shared AutoPair client & host state machine (Mode 2: copy-paste, plus shared backend)
//! - [`local_pair`]: Mode 4 — LAN HTTP `/api/autopair_hello` + `/api/autopair` (client & opt-in host)
//! - [`telegram_link`]: Mode 6 — Telegram Bot API 10.0 Bot-to-Bot `AYL1` framing (client & host)
//! - [`cloud_pair`]: Mode 3 — AutoYou Cloud OAuth PKCE S256, X25519 key pinning, SSE relay (client & host)
//! - [`bluetooth_pair`]: Mode 5 — BLE GATT `7f6b1d20-...` via `btleplug` & `ble-peripheral-rust` (client & host)

#![forbid(unsafe_code)]

pub mod autopair;
pub mod bluetooth_pair;
pub mod cloud_pair;
pub mod cpace;
pub mod http_client;
pub mod local_pair;
pub mod pake;
pub mod peer_link;
pub mod telegram_link;
