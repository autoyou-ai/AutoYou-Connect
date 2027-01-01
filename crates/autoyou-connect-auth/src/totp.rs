// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) — the defaults every
//! authenticator app and AutoYou-Server's `pyotp` setup use.

use crate::{AuthError, random_bytes};
use ring::hmac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const DIGITS: u32 = 6;
pub const PERIOD: u64 = 30;
/// Accept one step either side for clock skew.
pub const WINDOW: u64 = 1;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub struct TotpSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(..)")
    }
}

impl TotpSecret {
    /// A fresh 160-bit secret (RFC 4226 recommendation).
    pub fn generate() -> Result<Self, AuthError> {
        Ok(Self(Zeroizing::new(random_bytes::<20>()?.to_vec())))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        if !(10..=64).contains(&bytes.len()) {
            return Err(AuthError::Invalid);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// RFC 4648 base32, case-insensitive, spaces and padding ignored.
    pub fn from_base32(text: &str) -> Result<Self, AuthError> {
        let mut bits = 0u32;
        let mut count = 0u32;
        let mut out = Zeroizing::new(Vec::new());
        for ch in text.bytes().filter(|b| !matches!(b, b' ' | b'-' | b'=')) {
            let value = ALPHABET.iter().position(|a| *a == ch.to_ascii_uppercase()).ok_or(AuthError::Invalid)? as u32;
            bits = (bits << 5) | value;
            count += 5;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
                bits &= (1 << count) - 1;
            }
        }
        Self::from_bytes(&out)
    }

    pub fn to_base32(&self) -> String {
        let mut out = String::new();
        let mut bits = 0u32;
        let mut count = 0u32;
        for byte in self.0.iter() {
            bits = (bits << 8) | u32::from(*byte);
            count += 8;
            while count >= 5 {
                count -= 5;
                out.push(ALPHABET[((bits >> count) & 31) as usize] as char);
            }
            bits &= (1 << count) - 1;
        }
        if count > 0 {
            out.push(ALPHABET[((bits << (5 - count)) & 31) as usize] as char);
        }
        out
    }

    /// `otpauth://` URI for QR enrollment in any authenticator app.
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> String {
        let issuer = percent(issuer);
        format!(
            "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
            percent(account),
            self.to_base32()
        )
    }

    pub fn code_at_step(&self, step: u64) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0);
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let digest = tag.as_ref();
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = (u32::from(digest[offset] & 0x7f) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);
        format!("{:0width$}", binary % 10u32.pow(DIGITS), width = DIGITS as usize)
    }

    pub fn code_at(&self, unix_seconds: u64) -> String {
        self.code_at_step(unix_seconds / PERIOD)
    }

    /// Returns the matched time step, rejecting any step at or before
    /// `last_step` so a code cannot be replayed.
    pub fn verify(&self, code: &str, unix_seconds: u64, last_step: Option<u64>) -> Option<u64> {
        if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let now = unix_seconds / PERIOD;
        let mut matched = None;
        // Check every candidate so timing does not reveal which step matched.
        for step in now.saturating_sub(WINDOW)..=now.saturating_add(WINDOW) {
            let ok: bool = self.code_at_step(step).as_bytes().ct_eq(code.as_bytes()).into();
            if ok && last_step.is_none_or(|last| step > last) && matched.is_none() {
                matched = Some(step);
            }
        }
        matched
    }
}

fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn unix_seconds() -> u64 {
    autoyou_connect_wire::now_ms() / 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B, SHA1 secret "12345678901234567890", truncated to
    /// six digits.
    #[test]
    fn rfc6238_sha1_vectors() {
        let secret = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        for (time, expected) in [
            (59u64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(secret.code_at(time), expected, "time {time}");
        }
    }

    #[test]
    fn base32_round_trips_and_uri_is_well_formed() {
        let secret = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        assert_eq!(secret.to_base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let parsed = TotpSecret::from_base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(parsed.code_at(59), "287082");
        let uri = secret.otpauth_uri("AutoYou Connect", "studio mac");
        assert!(uri.starts_with("otpauth://totp/AutoYou%20Connect:studio%20mac?secret=GEZDGNBV"));
        assert!(TotpSecret::from_base32("not base32!").is_err());
    }

    #[test]
    fn window_and_replay_rules() {
        let secret = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        let now = 1111111111;
        let code = secret.code_at(now - PERIOD);
        let step = secret.verify(&code, now, None).unwrap();
        assert_eq!(step, now / PERIOD - 1);
        assert_eq!(secret.verify(&code, now, Some(step)), None, "replay");
        assert_eq!(secret.verify(&secret.code_at(now - 3 * PERIOD), now, None), None, "too old");
        assert_eq!(secret.verify("12345", now, None), None);
    }
}
