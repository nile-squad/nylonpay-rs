//! Structured SDK error taxonomy and wire error-suffix parsing.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed ALL-CAPS error reasons merchants branch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SdkErrorReason {
    /// Invalid, missing, revoked, or expired key, bad signature, or replay.
    Auth,
    /// Input rejected by client-side or server-side validation.
    Validation,
    /// Account or KYC transaction limits exceeded.
    Limit,
    /// Too many requests.
    RateLimit,
    /// Merchant account missing, inactive, or not verified for the operation.
    Account,
    /// Payment provider or engine rejected the operation.
    Provider,
    /// Reference already used for another account's transaction.
    Duplicate,
    /// Referenced transaction does not exist.
    NotFound,
    /// Unexpected server-side or response verification failure.
    Internal,
    /// This machine is offline (DNS or routing failure).
    Network,
    /// Nylon Pay did not complete the request (connection refused or gateway 502-504).
    ServicesDown,
    /// Request or status wait exceeded its configured timeout.
    Timeout,
}

impl SdkErrorReason {
    /// Return the deprecated lowercase category alias corresponding to this reason.
    pub fn category(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Validation => "validation",
            Self::Limit => "limit",
            Self::RateLimit => "rate_limit",
            Self::Account => "account",
            Self::Provider => "provider",
            Self::Duplicate => "duplicate",
            Self::NotFound => "not_found",
            Self::Internal => "internal",
            Self::Network | Self::ServicesDown => "network",
            Self::Timeout => "timeout",
        }
    }

    /// Map a wire `-- error-type: <category>` string to its `SdkErrorReason`.
    pub fn from_category(category: &str) -> Option<Self> {
        match category.to_ascii_lowercase().as_str() {
            "auth" => Some(Self::Auth),
            "validation" => Some(Self::Validation),
            "limit" => Some(Self::Limit),
            "rate_limit" => Some(Self::RateLimit),
            "account" => Some(Self::Account),
            "provider" => Some(Self::Provider),
            "duplicate" => Some(Self::Duplicate),
            "not_found" => Some(Self::NotFound),
            "internal" => Some(Self::Internal),
            "network" => Some(Self::Network),
            "timeout" => Some(Self::Timeout),
            _ => None,
        }
    }

    /// Return the canonical ALL-CAPS string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "AUTH",
            Self::Validation => "VALIDATION",
            Self::Limit => "LIMIT",
            Self::RateLimit => "RATE_LIMIT",
            Self::Account => "ACCOUNT",
            Self::Provider => "PROVIDER",
            Self::Duplicate => "DUPLICATE",
            Self::NotFound => "NOT_FOUND",
            Self::Internal => "INTERNAL",
            Self::Network => "NETWORK",
            Self::ServicesDown => "SERVICES_DOWN",
            Self::Timeout => "TIMEOUT",
        }
    }
}

impl fmt::Display for SdkErrorReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error returned by every synchronous SDK operation and passed to `on_error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{message}")]
pub struct SdkError {
    /// Stable ALL-CAPS reason merchants branch on.
    pub reason: SdkErrorReason,
    /// Deprecated lowercase category alias derived from `reason`.
    pub category: String,
    /// Humanized error message with no internal mechanics.
    pub message: String,
    /// Whether retrying the operation may succeed.
    pub retryable: bool,
    /// Optional machine error code sent when `x-nylon-features: error-code` is advertised.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl SdkError {
    /// Construct a new `SdkError` with `category` automatically derived from `reason`.
    pub fn new(reason: SdkErrorReason, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            reason,
            category: reason.category().to_string(),
            message: message.into(),
            retryable,
            code: None,
        }
    }

    /// Attach an optional machine code (such as `pin_invalid` or `unreachable`).
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Construct a non-retryable client-side validation error.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(SdkErrorReason::Validation, message, false)
    }
}

/// Parse the backend's `<message> -- error-type: <category> [-- error-code: <code>]`
/// suffix into `(clean_message, reason, optional_code)`.
pub fn parse_error_tail(
    raw_message: &str,
    status_code: Option<u16>,
) -> (String, SdkErrorReason, Option<String>) {
    let trimmed = raw_message.trim_end();
    let lower = trimmed.to_ascii_lowercase();

    if let Some(type_pos) = lower.rfind("-- error-type:") {
        let prefix = trimmed[..type_pos].trim_end();
        let after_type = trimmed[type_pos + "-- error-type:".len()..].trim();
        let after_lower = after_type.to_ascii_lowercase();

        let (cat_str, code_opt) = if let Some(code_pos) = after_lower.find("-- error-code:") {
            let cat = after_type[..code_pos].trim();
            let code = after_type[code_pos + "-- error-code:".len()..].trim();
            let code_valid =
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if code_valid {
                (cat, Some(code.to_string()))
            } else {
                (cat, None)
            }
        } else {
            (after_type, None)
        };

        let cat_valid = !cat_str.is_empty()
            && cat_str
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'_');
        if cat_valid {
            if let Some(reason) = SdkErrorReason::from_category(cat_str) {
                return (prefix.to_string(), reason, code_opt);
            }
        }
    }

    let fallback = match status_code {
        Some(408) => SdkErrorReason::Timeout,
        Some(429) => SdkErrorReason::RateLimit,
        Some(502..=504) => SdkErrorReason::ServicesDown,
        Some(s) if s >= 500 => SdkErrorReason::Internal,
        Some(s) if (400..500).contains(&s) => SdkErrorReason::Validation,
        _ => SdkErrorReason::Internal,
    };

    (raw_message.to_string(), fallback, None)
}
