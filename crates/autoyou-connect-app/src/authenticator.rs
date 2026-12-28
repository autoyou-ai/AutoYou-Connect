// SPDX-License-Identifier: Apache-2.0

//! Staged authenticator enrollment for the owner UI. No new key is committed
//! until a code from that key has been checked. Rotation leaves the old key
//! working until the replacement and the old factor are verified together.
use crate::{ApiError, Engine};
use autoyou_connect::{
    ConnectError,
    auth::{
        random_bytes,
        store::TotpRecord,
        totp::{TotpSecret, unix_seconds},
    },
    wire::auth::b64,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const EXPIRED: &str = "This setup expired. Start again to get a new key.";
const BAD_CODE: &str = "That code is wrong, expired or already used. Check the clock and use the next code.";
const BAD_KEY: &str = "Enter a Base32 setup key with 32 to 103 letters and digits from 2 to 7.";
const WAIT: &str = "Too many incorrect codes. Wait one minute before trying again.";

#[derive(Default)]
pub(super) struct Setup {
    pending: Option<Pending>,
    attempts: Option<(Instant, u8)>,
}

struct Pending {
    id: String,
    started: Instant,
    secret: TotpSecret,
    previous: Option<Zeroizing<String>>,
}

fn field<'a>(body: &'a Value, key: &str) -> &'a str {
    body[key].as_str().unwrap_or_default().trim()
}

pub(super) fn require_verified(engine: &Engine) -> Result<(), ApiError> {
    if !engine.node.host().snapshot().totp.is_some_and(|r| r.last_step.is_some()) {
        return Err(ApiError::new("setup_required", "Set up the authenticator and verify a code first."));
    }
    Ok(())
}

fn new_key(body: &Value) -> Result<TotpSecret, ApiError> {
    if !body["key"].is_null() {
        let raw = field(body, "key");
        if raw.len() > 180 {
            return Err(ApiError::invalid(BAD_KEY));
        }
        let normalized = Zeroizing::new(raw.trim_end_matches('=').replace([' ', '-'], "").to_ascii_uppercase());
        let secret = TotpSecret::from_base32(&normalized).map_err(|_| ApiError::invalid(BAD_KEY))?;
        if normalized.len() < 32 || secret.to_base32() != *normalized {
            return Err(ApiError::invalid(BAD_KEY));
        }
        Ok(secret)
    } else {
        TotpSecret::generate().map_err(|_| ApiError::invalid("Could not generate a setup key."))
    }
}

pub(super) fn command(engine: &Engine, action: &str, body: &Value) -> Result<Value, ApiError> {
    let mut setup = engine.authenticator.lock().unwrap_or_else(|p| p.into_inner());
    let host = engine.node.host();
    if setup.pending.as_ref().is_some_and(|p| p.started.elapsed() >= Duration::from_secs(300)) {
        setup.pending = None;
    }
    if action == "authenticator-cancel" {
        if setup.pending.as_ref().is_some_and(|p| p.id == field(body, "id")) {
            setup.pending = None;
        }
        return Ok(json!({}));
    }
    if let Some((start, count)) = setup.attempts {
        if start.elapsed() >= Duration::from_secs(60) {
            setup.attempts = None;
        } else if count >= 5 {
            return Err(ApiError::invalid(WAIT));
        }
    }
    if action == "authenticator-begin" {
        let secret = new_key(body)?;
        let key = Zeroizing::new(secret.to_base32());
        let previous = host.snapshot().totp.map(|r| Zeroizing::new(r.secret_base32));
        if previous.as_deref() == Some(&*key) {
            return Err(ApiError::invalid("Choose a different setup key."));
        }
        let id = b64(&random_bytes::<18>().map_err(|_| ApiError::invalid("Could not start setup."))?);
        let uri = Zeroizing::new(secret.otpauth_uri("AutoYou Connect", &engine.my_name()));
        let result = json!({"id":id,"qr":crate::qr::svg(&uri),"secret":key.as_str(),"replacing":previous.is_some()});
        setup.pending = Some(Pending { id, started: Instant::now(), secret, previous });
        return Ok(result);
    }
    let code = field(body, "code");
    let now = unix_seconds();
    setup.attempts.get_or_insert((Instant::now(), 0)).1 += 1;
    match action {
        "authenticator-check" => host.consume_authenticator(code).map_err(|_| ApiError::invalid(BAD_CODE))?,
        "authenticator-confirm" => {
            let p = setup.pending.as_ref().filter(|p| p.id == field(body, "id")).ok_or_else(|| ApiError::invalid(EXPIRED))?;
            let step =
                p.secret.verify(code, now, None).ok_or_else(|| ApiError::invalid("Check the six-digit code for the new key."))?;
            host.update(|state| {
                if state.totp.as_ref().map(|r| &r.secret_base32) != p.previous.as_deref() {
                    return Err(ConnectError::Invalid(EXPIRED.into()));
                }
                if let Some(r) = &state.totp {
                    let old = TotpSecret::from_base32(&r.secret_base32)?;
                    if old.verify(field(body, "current_code"), now, r.last_step).is_none() {
                        return Err(ConnectError::Denied("The current authenticator code was not accepted.".into()));
                    }
                }
                state.totp = Some(TotpRecord { secret_base32: p.secret.to_base32(), last_step: Some(step) });
                Ok(())
            })
            .map_err(|e| match e {
                ConnectError::Denied(_) => {
                    ApiError::invalid("Check the code from the old key. Use a new code if you already used this one.")
                }
                ConnectError::Invalid(_) => ApiError::invalid(EXPIRED),
                other => other.into(),
            })?;
            setup.pending = None;
        }
        _ => return Err(ApiError::invalid("Unknown setup action.")),
    }
    setup.attempts = None;
    Ok(json!({"verified":true}))
}
