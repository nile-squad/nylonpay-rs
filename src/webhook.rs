//! Standalone webhook signature verification with replay protection.

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::crypto::{constant_time_eq, hmac_sha256_hex, hmac_sha512_hex, is_canonical_hex};

/// Default replay-protection window in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECONDS: i64 = 300;

/// Explicit opt-out of webhook timestamp freshness checks.
///
/// Passing `Some(0)` means zero seconds (maximum strictness), not disabled.
pub const DISABLE_FRESHNESS_CHECK: i64 = -1;

/// Input for [`verify_webhook_signature`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyWebhookInput<'a> {
    /// Exact raw HTTP request body bytes (never decoded or re-serialized before HMAC).
    pub payload: &'a [u8],
    /// Value of `x-nylon-signature-v2` (128 lowercase hex) or `x-nylon-signature` (64 lowercase hex).
    pub signature: &'a str,
    /// Merchant webhook signing secret (separate from `api_secret`).
    pub secret: &'a str,
    /// Replay-protection window in seconds (default 300; 0 = strict; `-1` = disable).
    pub tolerance_seconds: Option<i64>,
}

/// Verify that an incoming webhook was signed by Nylon Pay and is not a replay.
///
/// Supports both `x-nylon-signature-v2` (128-character lowercase hex HMAC-SHA-512)
/// and `x-nylon-signature` (64-character lowercase hex HMAC-SHA-256).
/// Never panics on any input; returns `false` on any verification failure.
pub fn verify_webhook_signature(input: VerifyWebhookInput<'_>) -> bool {
    verify_webhook_signature_at(input, Utc::now().timestamp_millis())
}

/// Deterministic clock variant used by tests.
pub(crate) fn verify_webhook_signature_at(input: VerifyWebhookInput<'_>, now_ms: i64) -> bool {
    if input.secret.is_empty() || input.signature.is_empty() {
        return false;
    }

    let expected = if is_canonical_hex(input.signature, 128) {
        hmac_sha512_hex(input.secret.as_bytes(), input.payload)
    } else if is_canonical_hex(input.signature, 64) {
        hmac_sha256_hex(input.secret.as_bytes(), input.payload)
    } else {
        return false;
    };

    if !constant_time_eq(&expected, input.signature) {
        return false;
    }

    let tolerance = input.tolerance_seconds.unwrap_or(DEFAULT_TOLERANCE_SECONDS);
    if tolerance == DISABLE_FRESHNESS_CHECK {
        return true;
    }
    if tolerance < 0 {
        return false;
    }

    let Some(timestamp_ms) = extract_signed_timestamp_ms(input.payload) else {
        // Fail closed: authentic signature without verifiable timestamp cannot prove freshness.
        return false;
    };

    let age_ms = (now_ms - timestamp_ms).abs();
    age_ms <= tolerance.saturating_mul(1000)
}

fn extract_signed_timestamp_ms(payload: &[u8]) -> Option<i64> {
    let parsed: Value = serde_json::from_slice(payload).ok()?;
    let raw = parsed.as_object()?.get("timestamp")?;

    match raw {
        Value::Number(num) => {
            let f = num.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            Some(if f < 1e12 {
                (f * 1000.0) as i64
            } else {
                f as i64
            })
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() {
                    return Some(if f < 1e12 {
                        (f * 1000.0) as i64
                    } else {
                        f as i64
                    });
                }
            }
            DateTime::parse_from_rfc3339(trimmed)
                .ok()
                .map(|dt| dt.timestamp_millis())
        }
        _ => None,
    }
}
