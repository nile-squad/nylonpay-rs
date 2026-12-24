//! Cryptographic primitives: RFC 8785 (JCS) canonical JSON, HMAC-SHA-256/512
//! signing and verification, nonces, process fingerprint, and constant-time comparison.

use std::sync::OnceLock;

use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

static CACHED_FINGERPRINT: OnceLock<String> = OnceLock::new();

/// Serialize a JSON value into RFC 8785 (JCS) canonical form.
///
/// Object keys are sorted recursively by UTF-16 code unit order, arrays keep
/// their order, strings use minimal ES6 escaping (leaving `/`, `<`, `>`, `&`,
/// and non-ASCII characters literal), and there is no insignificant whitespace.
pub fn create_canonical_payload(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_escaped_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 mandates sorting object keys by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Build the dot-separated signing material `fingerprint.nonce.timestamp.canonical`.
pub fn create_signature_payload(
    fingerprint: &str,
    nonce: &str,
    timestamp: &str,
    payload: &Value,
) -> String {
    format!(
        "{}.{}.{}.{}",
        fingerprint,
        nonce,
        timestamp,
        create_canonical_payload(payload)
    )
}

/// Compute a v1 HMAC-SHA-256 (64 lowercase hex) request signature over the inner payload.
pub fn create_signature(
    fingerprint: &str,
    nonce: &str,
    timestamp: &str,
    payload: &Value,
    secret: &str,
) -> String {
    let material = create_signature_payload(fingerprint, nonce, timestamp, payload);
    hmac_sha256_hex(secret.as_bytes(), material.as_bytes())
}

/// Compute a v2 post-quantum-aligned HMAC-SHA-512 (128 lowercase hex) request signature.
pub fn create_signature_v2(
    fingerprint: &str,
    nonce: &str,
    timestamp: &str,
    payload: &Value,
    secret: &str,
) -> String {
    let material = create_signature_payload(fingerprint, nonce, timestamp, payload);
    hmac_sha512_hex(secret.as_bytes(), material.as_bytes())
}

/// Verify a backend response signature over `data` (with `_responseSignature`
/// removed and `_requestNonce` still present).
///
/// Accepts both 128-character lowercase hex HMAC-SHA-512 (v2) and 64-character
/// lowercase hex HMAC-SHA-256 (v1). Rejects uppercase hex and any malformed
/// signature without panicking.
pub fn verify_response_signature(data: &Value, signature: &str, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let canonical = create_canonical_payload(data);
    let expected = if is_canonical_hex(signature, 128) {
        hmac_sha512_hex(secret.as_bytes(), canonical.as_bytes())
    } else if is_canonical_hex(signature, 64) {
        hmac_sha256_hex(secret.as_bytes(), canonical.as_bytes())
    } else {
        return false;
    };
    constant_time_eq(&expected, signature)
}

/// Check that `s` has exact length `expected_len` and contains only lowercase ASCII hex digits.
pub(crate) fn is_canonical_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Length-guarded constant-time string comparison backed by `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Compute lowercase hex HMAC-SHA-256 over raw bytes.
pub fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Compute lowercase hex HMAC-SHA-512 over raw bytes.
pub fn hmac_sha512_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha512::new_from_slice(secret).expect("HMAC accepts keys of any size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Generate a 32-character lowercase hex cryptographic nonce (16 random bytes).
pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Return current UTC epoch milliseconds as a decimal string.
pub fn create_timestamp() -> String {
    Utc::now().timestamp_millis().to_string()
}

/// Return the stable per-process 64-character lowercase hex fingerprint
/// matching Spec D4 (`type|platform|arch|release|hostname`, no runtime version).
pub(crate) fn fingerprint() -> &'static str {
    CACHED_FINGERPRINT.get_or_init(|| {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "unknown".to_string());
        let platform = match std::env::consts::OS {
            "macos" => "darwin",
            "windows" => "win32",
            other => other,
        };
        let components = format!(
            "type:{}|platform:{}|arch:{}|release:{}|hostname:{}",
            std::env::consts::FAMILY,
            platform,
            std::env::consts::ARCH,
            std::env::consts::OS,
            hostname
        );
        let mut hasher = Sha256::new();
        hasher.update(components.as_bytes());
        hex::encode(hasher.finalize())
    })
}
