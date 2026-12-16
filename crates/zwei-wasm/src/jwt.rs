//! Local JWT inspector (M6W, ADR 0011).
//!
//! Decodes the header and payload in the browser with an own base64url
//! decoder; no dependency, no network. The signature is never returned, only
//! its decoded byte length.
//!
//! [`inspect`] returns JSON:
//! `{"header": {…}, "payload": {…}, "signature_len": n, "warnings": [ids],
//!   "iss": value | null}`. Warnings are `alg_none`, `service_role`, `no_exp`,
//! and `expired` (Unix seconds `now`).

use serde_json::{Value, json};

use crate::api::ApiError;

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::BadInput(message.into())
}

fn base64url_value(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("invalid base64url character".to_string()),
    }
}

fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if !input.is_ascii() {
        return Err("invalid base64url character".to_string());
    }

    let mut end = bytes.len();
    let mut padding = 0;
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        padding += 1;
        if padding > 2 {
            return Err("invalid base64url padding".to_string());
        }
    }
    let body = &bytes[..end];
    if body.contains(&b'=') {
        return Err("invalid base64url character".to_string());
    }
    if padding > 0 {
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64url padding length".to_string());
        }
        let expected = (4 - body.len() % 4) % 4;
        if padding != expected {
            return Err("invalid base64url padding length".to_string());
        }
    }

    let remainder = body.len() % 4;
    if remainder == 1 {
        return Err("invalid base64url length".to_string());
    }

    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut i = 0;
    while i + 4 <= body.len() {
        let a = base64url_value(body[i])?;
        let b = base64url_value(body[i + 1])?;
        let c = base64url_value(body[i + 2])?;
        let d = base64url_value(body[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push(((b & 0x0f) << 4) | (c >> 2));
        out.push(((c & 0x03) << 6) | d);
        i += 4;
    }
    match remainder {
        2 => {
            let a = base64url_value(body[i])?;
            let b = base64url_value(body[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = base64url_value(body[i])?;
            let b = base64url_value(body[i + 1])?;
            let c = base64url_value(body[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push(((b & 0x0f) << 4) | (c >> 2));
        }
        _ => {}
    }
    Ok(out)
}

fn decode_object(part: &str, what: &str) -> Result<Value, ApiError> {
    let bytes = decode_base64url(part).map_err(|m| bad(format!("{what}: {m}")))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad(format!("{what}: not valid UTF-8")))?;
    let value: Value =
        serde_json::from_str(text).map_err(|e| bad(format!("{what}: not valid JSON: {e}")))?;
    if !value.is_object() {
        return Err(bad(format!("{what}: not a JSON object")));
    }
    Ok(value)
}

/// Inspects a compact JWS/JWT at Unix seconds `now`.
///
/// Malformed tokens (not 3 parts, bad base64url, non-JSON or non-object
/// header/payload) are [`ApiError::BadInput`]. The signature is decoded
/// only to validate it and report its byte length; its value is never
/// included in the output or in errors.
pub fn inspect(text: &str, now: u64) -> Result<String, ApiError> {
    let trimmed = text.trim();
    let token = if trimmed.len() >= 7
        && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"Bearer")
        && trimmed.as_bytes()[6].is_ascii_whitespace()
    {
        trimmed[6..].trim()
    } else {
        trimmed
    };
    if token.contains('\u{2022}') {
        return Err(bad(
            "token looks masked (\u{2022}); copy it again from the source",
        ));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(bad("JWT must have 3 dot-separated parts"));
    }

    let header = decode_object(parts[0], "header")?;
    let payload = decode_object(parts[1], "payload")?;
    let signature = decode_base64url(parts[2]).map_err(|m| bad(format!("signature: {m}")))?;

    let mut warnings: Vec<&str> = Vec::new();
    if header
        .get("alg")
        .and_then(Value::as_str)
        .is_some_and(|alg| alg.eq_ignore_ascii_case("none"))
    {
        warnings.push("alg_none");
    }
    if payload.get("role").and_then(Value::as_str) == Some("service_role") {
        warnings.push("service_role");
    }
    match payload.get("exp").and_then(Value::as_f64) {
        None => warnings.push("no_exp"),
        Some(exp) if exp <= now as f64 => warnings.push("expired"),
        Some(_) => {}
    }

    let iss = payload.get("iss").cloned().unwrap_or(Value::Null);
    Ok(json!({
        "header": header,
        "payload": payload,
        "signature_len": signature.len(),
        "warnings": warnings,
        "iss": iss,
    })
    .to_string())
}
