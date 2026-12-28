// SPDX-License-Identifier: Apache-2.0
//! Browser cookies are host scoped, never port scoped. Give each tunnel a
//! fresh host and a separate namespace even for direct loopback clients.
use super::*;

pub(super) fn namespace(token: &str) -> String {
    format!("ayc-{}", hex_encode(&Sha256::digest(token.as_bytes())[..16]))
}
pub(super) fn from_server(token: &str, value: &str) -> Option<String> {
    let mut parts = value.split(';');
    let pair = parts.next()?.trim();
    let (name, _) = pair.split_once('=')?;
    if name.trim().is_empty() || name.eq_ignore_ascii_case("ayc_proxy_token") {
        return None;
    }
    let mut out = format!("{}-{pair}", namespace(token));
    for part in parts {
        if !part.split('=').next()?.trim().eq_ignore_ascii_case("domain") {
            out.push_str("; ");
            out.push_str(part.trim());
        }
    }
    Some(out)
}
pub(super) fn to_server(token: &str, value: &str) -> Option<String> {
    let prefix = format!("{}-", namespace(token));
    let pairs: Vec<_> = value.split(';').filter_map(|s| s.trim().strip_prefix(&prefix)).filter(|s| s.contains('=')).collect();
    (!pairs.is_empty()).then(|| pairs.join("; "))
}

#[test]
fn unrelated_cookies_and_authority_do_not_cross_tunnels() {
    let set = from_server("one", "sid=first; Domain=localhost; Path=/; HttpOnly").unwrap();
    assert!(!set.contains("Domain"));
    let cookies = format!("sid=other; ayc_proxy_token=secret; {}", set.split(';').next().unwrap());
    assert_eq!(to_server("one", &cookies).as_deref(), Some("sid=first"));
    assert!(to_server("two", &cookies).is_none());
    assert!(from_server("one", "ayc_proxy_token=other").is_none());
}
