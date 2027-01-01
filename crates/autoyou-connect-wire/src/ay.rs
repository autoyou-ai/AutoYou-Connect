// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AY/1 is an inert transport envelope. Only authenticated inner messages
//! may select network destinations or grant access.
use crate::{ProtocolError, ProtocolError::InvalidEnvelope, auth::b64, now_ms};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

pub struct Envelope {
    pub payload: String,
    pub mode: String,
    pub key: String,
    pub nonce: String,
    pub expires: u64,
}

fn field(raw: &str, max: usize) -> Result<Vec<u8>, ProtocolError> {
    if raw.is_empty() || raw.len() > (max * 4).div_ceil(3) {
        return Err(InvalidEnvelope);
    }
    URL_SAFE_NO_PAD.decode(raw).map_err(|_| InvalidEnvelope)
}

pub fn parse(link: &str, action: &str) -> Result<Envelope, ProtocolError> {
    if link.len() > 131072 || !link.is_ascii() {
        return Err(InvalidEnvelope);
    }
    let (prefix, fragment) = link.split_once('#').ok_or(InvalidEnvelope)?;
    let ["1", kind, deadline, nonce, mode, key, quic, iroh, lan, rtc, data] =
        <[&str; 11]>::try_from(fragment.splitn(12, '.').collect::<Vec<_>>()).map_err(|_| InvalidEnvelope)?
    else {
        return Err(InvalidEnvelope);
    };
    let now = now_ms() / 1000;
    let expires = deadline.parse::<u64>().map_err(|_| InvalidEnvelope)?;
    if kind != action
        || prefix != format!("ay://{kind}")
        || deadline.len() != 10
        || !deadline.bytes().all(|b| b.is_ascii_digit())
        || expires > now + 600
        || field(nonce, 16)?.len() != 16
        || (key != "-" && field(key, 32)?.len() != 32)
    {
        return Err(InvalidEnvelope);
    }
    if expires <= now {
        return Err(ProtocolError::Expired);
    }
    for (idx, hint) in [quic, iroh, lan, rtc].into_iter().enumerate() {
        if hint == "-" {
            continue;
        }
        let value = String::from_utf8(field(hint, 4096)?).map_err(|_| InvalidEnvelope)?;
        let valid = match idx {
            0 => value.starts_with("quic://"),
            1 => value.starts_with("endpoint"),
            2 => value.rsplit_once(':').is_some_and(|(host, port)| {
                !host.is_empty()
                    && host.bytes().all(|c| c.is_ascii_hexdigit() || b"[]:.".contains(&c))
                    && (1..=5).contains(&port.len())
                    && port.bytes().all(|c| c.is_ascii_digit())
            }),
            _ => value.starts_with("https://") || value.starts_with("wss://"),
        };
        if key == "-" || !valid || !value.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(InvalidEnvelope);
        }
    }
    let payload = String::from_utf8(field(data, 65536)?).map_err(|_| InvalidEnvelope)?;
    let valid = match (kind, mode) {
        ("c", "invite" | "password" | "password_totp" | "link") => payload.starts_with("ayc1."),
        ("a", "pap") => payload.starts_with("aypap1."),
        ("l", "peer") => payload.starts_with("/peerpair\nv3.") || payload.starts_with("/peerpair_answer\nv3."),
        ("p", "request") => payload.starts_with("/autopair\n") || payload.starts_with("/autopair_hello\n"),
        ("p", "reply") => payload.starts_with('/'),
        ("p", "live") => payload.starts_with('{'),
        _ => false,
    };
    if !valid || payload.contains('\0') {
        return Err(InvalidEnvelope);
    }
    Ok(Envelope { payload, mode: mode.into(), key: key.into(), expires, nonce: nonce.into() })
}

pub fn issue(
    action: &str,
    mode: &str,
    payload: &str,
    key: Option<&[u8]>,
    hints: [Option<&str>; 4],
    expiry: Option<u64>,
) -> Result<String, ProtocolError> {
    let limit = now_ms() / 1000 + 600;
    let expires = expiry.unwrap_or(limit).min(limit);
    // Each inner invitation already carries random single-use material. Keep
    // its receipt stable when the same invitation is displayed again.
    let nonce = b64(&Sha256::digest(payload.as_bytes())[..16]);
    let key = key.map(b64).unwrap_or_else(|| "-".into());
    let routes = hints.map(|v| v.map(|s| b64(s.as_bytes())).unwrap_or_else(|| "-".into())).join(".");
    let uri = format!("ay://{action}#1.{action}.{expires}.{nonce}.{mode}.{key}.{routes}.{}", b64(payload.as_bytes()));
    parse(&uri, action)?;
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_conformance_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../../../protocol/ay-v1/vectors.json")).unwrap();
        let now = now_ms() / 1000;
        let rebase = |uri: &str| {
            uri.replace(".1893456090.", &format!(".{}.", now + 90))
                .replace(".1893456601.", &format!(".{}.", now + 601))
                .replace(".1893456000.", &format!(".{now}."))
        };
        for case in vectors["valid"].as_array().unwrap() {
            let uri = rebase(case["uri"].as_str().unwrap());
            let action = case["action"].as_str().unwrap();
            let ticket = parse(&uri, action).unwrap();
            assert_eq!(ticket.mode, case["mode"].as_str().unwrap());
            assert_eq!(ticket.payload, case["payload"].as_str().unwrap());
        }
        for case in vectors["invalid"].as_array().unwrap() {
            assert!(parse(&rebase(case.as_str().unwrap()), "p").is_err());
        }
    }

    #[test]
    fn strict_fragment_and_route_binding() {
        let link = issue("p", "reply", "/otp\nexample", None, [None; 4], None).unwrap();
        assert_eq!(parse(&link, "p").unwrap().payload, "/otp\nexample");
        assert!(parse(&link, "c").is_err());
        assert!(parse(&link.replace("#", "?"), "p").is_err());
        assert!(parse(&format!("{link}."), "p").is_err());
        assert!(issue("p", "reply", "/otp\nexample", None, [Some("quic://example"), None, None, None], None).is_err());
        assert!(issue("p", "reply", "/otp\nexample", None, [None; 4], Some(1)).is_err());
        let old = link.replacen(&link[11..21], &(now_ms() / 1000 - 1).to_string(), 1);
        assert_eq!(parse(&old, "p").err(), Some(ProtocolError::Expired));
    }
}
