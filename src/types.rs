//! Public data types, constants, configuration, events, and hooks for the Nylon Pay SDK.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::errors::{SdkError, SdkErrorReason};

/// Default production API endpoint (complete URL including path).
pub const DEFAULT_BASE_URL: &str = "https://api.nylonpay.com/api/services";

/// Original production API endpoint, still served for legacy integrations.
pub const LEGACY_BASE_URL: &str = "https://api.nylonpay.nilesquad.com/api/services";

/// Default per-attempt HTTP timeout in milliseconds (90 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 90_000;

/// Default retry attempts after the initial request.
pub const DEFAULT_MAX_RETRIES: u32 = 3;

/// Default base poll interval in milliseconds (2 seconds).
pub const DEFAULT_MAX_POLL_INTERVAL_MS: u64 = 2_000;

/// Default maximum response body size in bytes (10 MB).
pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

/// Maximum custom SMS length in UTF-16 code units.
pub const SMS_MESSAGE_MAX_LENGTH: usize = 160;

/// Maximum number of line items allowed on an invoice.
pub const MAX_INVOICE_ITEMS: usize = 50;

/// Unreachable message when this host cannot reach the network (`NETWORK`).
pub const UNREACHABLE_HOST_OFFLINE: &str = "host has no internet connection";

/// Unreachable message when Nylon Pay services do not complete a request (`SERVICES_DOWN`).
pub const UNREACHABLE_NYLON_DOWN: &str = "Nylon Pay services seem to be down";

/// Supported ISO 4217 currency codes.
pub const SUPPORTED_CURRENCIES: &[&str] = &[
    "USD", "EUR", "GBP", "KES", "UGX", "TZS", "RWF", "CDF", "XAF",
];

/// Canonical Nylon failure codes.
pub const FAILURE_CODES: &[&str] = &[
    "provider_rejection",
    "customer_timeout",
    "insufficient_balance",
    "invalid_number",
    "internal_error",
    "limit_exceeded",
    "cancelled",
    "pin_invalid",
    "prompt_expired",
];

/// Valid values for sandbox `test_outcome`.
pub const SANDBOX_TEST_OUTCOMES: &[&str] = &[
    "success",
    "fail",
    "provider_rejection",
    "customer_timeout",
    "insufficient_balance",
    "invalid_number",
    "internal_error",
    "limit_exceeded",
    "cancelled",
    "pin_invalid",
    "prompt_expired",
];

/// Valid values for sandbox `prompt`.
pub const SANDBOX_PROMPTS: &[&str] = &["pin"];

/// Boxed future helper for async hooks and callbacks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Behavior when a polled payment reports `delayed: true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnDelayed {
    /// Keep polling until terminal state (default).
    #[default]
    Wait,
    /// Resolve immediately with the still-pending transaction.
    Return,
}

/// Global error handler invoked once per final operation error.
pub type SdkErrorHandler = Arc<dyn Fn(&SdkError) + Send + Sync>;

/// Result summary delivered to `after_collect` and `after_payout` hooks.
#[derive(Debug, Clone)]
pub enum HookResult {
    /// Operation initiated successfully.
    Ok {
        /// Transaction reference.
        reference: String,
        /// Initial transaction status.
        status: String,
    },
    /// Operation failed.
    Err(SdkError),
}

/// Input handed to `after_*` hooks: both the normalized wire input and the
/// untouched original merchant input in `raw`.
#[derive(Debug, Clone)]
pub struct AfterHookInput<T> {
    /// Final validated and normalized input sent on the wire.
    pub wire: T,
    /// Original untouched input supplied by the caller.
    pub raw: T,
}

/// Boxed future returned by a `before_*` hook.
pub type BeforeFuture<T> = BoxFuture<'static, Result<Option<T>, String>>;

/// Async function type for a `before_*` lifecycle hook.
pub type BeforeHookFn<T> = Arc<dyn Fn(T) -> BeforeFuture<T> + Send + Sync>;

/// Boxed future returned by an `after_*` hook.
pub type AfterFuture = BoxFuture<'static, Result<(), String>>;

/// Async function type for an `after_*` lifecycle hook.
pub type AfterHookFn<T> = Arc<dyn Fn(HookResult, AfterHookInput<T>) -> AfterFuture + Send + Sync>;

/// Error handler callback invoked when a lifecycle hook returns an error or panics.
pub type HookErrorHandler = Arc<dyn Fn(String) + Send + Sync>;

/// Wrapper for a `before_*` lifecycle hook.
pub struct BeforeHook<T> {
    /// Toggle to disable this hook without removing it (default: `true`).
    pub enabled: bool,
    /// Hook function; returning `Some(mutated)` replaces the input after re-validation.
    pub func: BeforeHookFn<T>,
    /// Required error handler receiving any failure from `func`.
    pub on_error: HookErrorHandler,
}

impl<T> Clone for BeforeHook<T> {
    fn clone(&self) -> Self {
        Self {
            enabled: self.enabled,
            func: Arc::clone(&self.func),
            on_error: Arc::clone(&self.on_error),
        }
    }
}

/// Wrapper for an `after_*` lifecycle hook.
pub struct AfterHook<T> {
    /// Toggle to disable this hook without removing it (default: `true`).
    pub enabled: bool,
    /// Hook function receiving the outcome and both wire and raw inputs.
    pub func: AfterHookFn<T>,
    /// Required error handler receiving any failure from `func`.
    pub on_error: HookErrorHandler,
}

impl<T> Clone for AfterHook<T> {
    fn clone(&self) -> Self {
        Self {
            enabled: self.enabled,
            func: Arc::clone(&self.func),
            on_error: Arc::clone(&self.on_error),
        }
    }
}

/// Optional lifecycle hooks for collections and payouts.
#[derive(Clone, Default)]
pub struct SdkHooks {
    /// Runs after input validation and before sending a collection.
    pub before_collect: Option<BeforeHook<CollectPaymentInput>>,
    /// Runs after a collection call returns (success or failure).
    pub after_collect: Option<AfterHook<CollectPaymentInput>>,
    /// Runs after input validation and before sending a payout.
    pub before_payout: Option<BeforeHook<MakePayoutInput>>,
    /// Runs after a payout call returns (success or failure).
    pub after_payout: Option<AfterHook<MakePayoutInput>>,
}

impl fmt::Debug for SdkHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdkHooks")
            .field("before_collect", &self.before_collect.is_some())
            .field("after_collect", &self.after_collect.is_some())
            .field("before_payout", &self.before_payout.is_some())
            .field("after_payout", &self.after_payout.is_some())
            .finish()
    }
}

/// Client configuration passed to [`crate::create_nylon_pay`].
#[derive(Clone)]
pub struct NylonPayConfig {
    /// Merchant API key starting with `npk_`.
    pub api_key: String,
    /// Merchant API secret starting with `nps_`.
    pub api_secret: String,
    /// Complete API endpoint URL. Defaults to [`DEFAULT_BASE_URL`].
    pub base_url: Option<String>,
    /// Per-attempt HTTP timeout. Defaults to 90 seconds.
    pub timeout: Option<Duration>,
    /// Number of retries after the first attempt. Defaults to 3.
    pub max_retries: Option<u32>,
    /// Base poll interval for `PaymentInstance`. Defaults to 2 seconds.
    pub max_poll_interval: Option<Duration>,
    /// Optional cap on total polling duration. Default: poll until terminal.
    pub max_poll_duration: Option<Duration>,
    /// Optional cap on total poll attempts. Default: poll until terminal.
    pub max_poll_attempts: Option<u32>,
    /// Behavior when `delayed: true` is returned during polling.
    pub on_delayed: OnDelayed,
    /// Force a new client instance instead of reusing the per-key singleton.
    pub force: bool,
    /// Optional lifecycle hooks.
    pub hooks: Option<SdkHooks>,
    /// Optional global error callback invoked once per final operation error.
    pub on_error: Option<SdkErrorHandler>,
    /// Maximum response body size in bytes. Defaults to 10 MB.
    pub max_response_bytes: Option<usize>,
}

impl NylonPayConfig {
    /// Create a configuration with required credentials and spec defaults.
    pub fn new(api_key: impl Into<String>, api_secret: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            api_secret: api_secret.into(),
            base_url: None,
            timeout: None,
            max_retries: None,
            max_poll_interval: None,
            max_poll_duration: None,
            max_poll_attempts: None,
            on_delayed: OnDelayed::Wait,
            force: false,
            hooks: None,
            on_error: None,
            max_response_bytes: None,
        }
    }

    /// Return the resolved base URL.
    pub fn resolved_base_url(&self) -> &str {
        self.base_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(DEFAULT_BASE_URL)
    }

    /// Return the resolved per-attempt timeout.
    pub fn resolved_timeout(&self) -> Duration {
        self.timeout
            .unwrap_or(Duration::from_millis(DEFAULT_TIMEOUT_MS))
    }

    /// Return the resolved retry count.
    pub fn resolved_max_retries(&self) -> u32 {
        self.max_retries.unwrap_or(DEFAULT_MAX_RETRIES)
    }

    /// Return the resolved base poll interval.
    pub fn resolved_max_poll_interval(&self) -> Duration {
        self.max_poll_interval
            .unwrap_or(Duration::from_millis(DEFAULT_MAX_POLL_INTERVAL_MS))
    }

    /// Return the resolved response size bound.
    pub fn resolved_max_response_bytes(&self) -> usize {
        self.max_response_bytes.unwrap_or(MAX_RESPONSE_BYTES)
    }
}

impl fmt::Debug for NylonPayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NylonPayConfig")
            .field("api_key", &self.api_key)
            .field("api_secret", &"[REDACTED]")
            .field("base_url", &self.resolved_base_url())
            .field("max_retries", &self.resolved_max_retries())
            .field("on_delayed", &self.on_delayed)
            .field("force", &self.force)
            .finish()
    }
}

/// Customer details for collections and payouts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Customer {
    /// Customer full name.
    pub name: String,
    /// Phone number in local or international format; normalized before signing.
    pub phone_number: String,
    /// Optional customer email address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// Bank details required when collecting via `method = "bank"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BankDetails {
    /// Bank account number.
    pub account_number: String,
    /// Bank name.
    pub bank_name: String,
}

/// Custom SMS sent to the payer when a collection succeeds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectSms {
    /// Message text (1 to 160 UTF-16 code units after trimming).
    pub message: String,
}

/// Input for `collect_payment` and `collect_payment_and_resolve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectPaymentInput {
    /// Positive integer amount in the smallest currency unit.
    pub amount: i64,
    /// ISO 4217 currency code (e.g. `"UGX"`, `"KES"`).
    pub currency: String,
    /// Payer details.
    pub customer: Customer,
    /// Human-readable narration.
    pub description: String,
    /// Optional UUID idempotency reference (auto-generated when omitted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Payment method: `"mobileMoney"` (default) or `"bank"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Required when `method` is `"bank"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bank: Option<BankDetails>,
    /// Optional smart tags (up to 10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Optional arbitrary key-value metadata (sent untouched).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
    /// Sandbox-only forced outcome: `"success"`, `"fail"`, or a `FailureCode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_outcome: Option<String>,
    /// Sandbox-only PIN simulator prompt (`"pin"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Optional payer SMS text sent on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<CollectSms>,
}

/// Payout destination account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Destination {
    /// Account holder full name.
    pub account_holder_name: String,
    /// Wallet number or bank account number.
    pub account_number: String,
    /// Bank name (omit for mobile money payouts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bank_name: Option<String>,
    /// Mobile money phone number receiving the funds (required on every payout).
    pub phone: String,
}

/// Input for `make_payout` and `make_payout_and_resolve`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MakePayoutInput {
    /// Positive integer amount in the smallest currency unit.
    pub amount: i64,
    /// ISO 4217 currency code.
    pub currency: String,
    /// Recipient customer details.
    pub customer: Customer,
    /// Destination wallet or bank account.
    pub destination: Destination,
    /// Human-readable narration.
    pub description: String,
    /// Optional UUID idempotency reference (auto-generated when omitted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Optional smart tags (up to 10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Optional arbitrary key-value metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
    /// Sandbox-only forced outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_outcome: Option<String>,
    /// Sandbox-only PIN simulator prompt (`"pin"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

/// Input for `get_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetStatusInput {
    /// Transaction reference.
    pub reference: String,
}

/// Input for `get_transaction`. At least one of `id` or `reference` is required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionInput {
    /// Platform transaction UUID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Merchant transaction reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// Input for `verify_phone`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyPhoneInput {
    /// Phone number in local (Uganda) or international format.
    pub phone_number: String,
    /// Optional routing purpose: `"collection"` or `"payout"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

/// Line item on a hosted invoice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceItem {
    /// Line item description.
    pub name: String,
    /// Positive integer quantity.
    pub quantity: i64,
    /// Positive integer unit price in smallest currency unit.
    pub unit_price: i64,
}

/// Input for `create_invoice`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInvoiceInput {
    /// Positive integer invoice total in smallest currency unit.
    pub amount: i64,
    /// ISO 4217 currency code.
    pub currency: String,
    /// Customer email address receiving the invoice link.
    pub customer_email: String,
    /// Optional customer display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_name: Option<String>,
    /// Optional customer phone number to pre-fill checkout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_phone: Option<String>,
    /// Optional invoice narration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional ISO 8601 due date string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_date: Option<String>,
    /// Optional line items (max 50).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<InvoiceItem>>,
    /// Optional free-form merchant reference stored for reconciliation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merchant_reference: Option<String>,
    /// Optional smart tags (up to 10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Optional key-value metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
}

/// Input for `list_transactions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTransactionsInput {
    /// Filter by tags using AND semantics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Filter by transaction status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Filter by transaction type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// Page size (1 to 100, default 20).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Zero-based pagination offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Inclusive lower bound ISO 8601 datetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_after: Option<String>,
    /// Inclusive upper bound ISO 8601 datetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_before: Option<String>,
}

/// Full transaction record returned by `get_transaction`, `wait`, and resolve operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transaction {
    /// Platform transaction UUID.
    #[serde(default)]
    pub id: String,
    /// Merchant reference.
    #[serde(default)]
    pub reference: String,
    /// Amount in smallest currency unit.
    #[serde(default, deserialize_with = "deserialize_i64_or_string")]
    pub amount: i64,
    /// ISO 4217 currency code.
    #[serde(default)]
    pub currency: String,
    /// Transaction status (`pending`, `processing`, `on_hold`, `successful`, `failed`, `cancelled`).
    #[serde(default)]
    pub status: String,
    /// Transaction type (`collection`, `payout`, etc.).
    #[serde(default)]
    pub r#type: Option<String>,
    /// Payment method (`mobileMoney` or `bank`).
    #[serde(default)]
    pub method: Option<String>,
    /// Narration.
    #[serde(default)]
    pub description: Option<String>,
    /// True when replaying an existing transaction for a reused reference.
    #[serde(default)]
    pub duplicate: Option<bool>,
    /// Underlying operator transaction ID.
    #[serde(default)]
    pub operator_tid: Option<String>,
    /// Normalized customer phone number.
    #[serde(default)]
    pub phone: Option<String>,
    /// Customer email.
    #[serde(default)]
    pub email: Option<String>,
    /// Human-readable failure reason on failed/cancelled transactions.
    #[serde(default)]
    pub failure_reason: Option<String>,
    /// Structured failure category.
    #[serde(default)]
    pub failure_category: Option<String>,
    /// Structured Nylon failure code.
    #[serde(default)]
    pub failure_code: Option<String>,
    /// Humanized status text (e.g. for `on_hold` payouts).
    #[serde(default)]
    pub status_text: Option<String>,
    /// Merchant metadata returned untouched.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Attached smart tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// `"test"` or `"live"`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Creation timestamp (ISO 8601).
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last update timestamp (ISO 8601).
    #[serde(default)]
    pub updated_at: Option<String>,
    /// True when a non-terminal payment has exceeded the delayed threshold.
    #[serde(default)]
    pub delayed: Option<bool>,
}

/// One-shot status check response from `get_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    /// Platform transaction UUID.
    #[serde(default)]
    pub id: String,
    /// Merchant reference.
    #[serde(default)]
    pub reference: String,
    /// Current status.
    #[serde(default)]
    pub status: String,
    /// Amount in smallest currency unit.
    #[serde(default, deserialize_with = "deserialize_i64_or_string")]
    pub amount: i64,
    /// ISO 4217 currency code.
    #[serde(default)]
    pub currency: String,
    /// Underlying operator transaction ID.
    #[serde(default)]
    pub operator_tid: Option<String>,
    /// Failure reason when failed.
    #[serde(default)]
    pub failure_reason: Option<String>,
    /// Failure category when failed.
    #[serde(default)]
    pub failure_category: Option<String>,
    /// Failure code when failed.
    #[serde(default)]
    pub failure_code: Option<String>,
    /// Humanized status description.
    #[serde(default)]
    pub status_text: Option<String>,
    /// Last update timestamp.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// True when the payment has been pending longer than the delayed threshold.
    #[serde(default)]
    pub delayed: Option<bool>,
}

/// Phone verification response from `verify_phone`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneVerification {
    /// Normalized phone number.
    #[serde(default)]
    pub phone_number: String,
    /// Registered customer name.
    #[serde(default)]
    pub customer_name: String,
    /// Whether the number is verified.
    #[serde(default)]
    pub verified: bool,
}

/// Hosted invoice response from `create_invoice`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceResponse {
    /// Invoice UUID.
    #[serde(default)]
    pub id: String,
    /// Human-readable invoice number.
    #[serde(default)]
    pub invoice_number: Option<String>,
    /// Hosted checkout link.
    #[serde(default)]
    pub payment_link: String,
    /// Optional alias URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Amount as string.
    #[serde(default, deserialize_with = "deserialize_string_or_number")]
    pub amount: String,
    /// ISO 4217 currency code.
    #[serde(default)]
    pub currency: String,
    /// Invoice status.
    #[serde(default)]
    pub status: String,
}

/// Summary row inside `ListTransactionsResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionSummary {
    /// Transaction UUID.
    #[serde(default)]
    pub id: String,
    /// Merchant reference.
    #[serde(default)]
    pub reference: String,
    /// Amount in smallest currency unit.
    #[serde(default, deserialize_with = "deserialize_i64_or_string")]
    pub amount: i64,
    /// Currency code.
    #[serde(default)]
    pub currency: String,
    /// Current status.
    #[serde(default)]
    pub status: String,
    /// Transaction type.
    #[serde(default)]
    pub r#type: String,
    /// Payment method.
    #[serde(default)]
    pub method: Option<String>,
    /// `"test"` or `"live"`.
    #[serde(default)]
    pub mode: String,
    /// Tags attached to this transaction.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Creation timestamp.
    #[serde(default)]
    pub created_at: String,
    /// Last update timestamp.
    #[serde(default)]
    pub updated_at: String,
}

/// Paginated list returned by `list_transactions` and `get_transactions_by_tag`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTransactionsResponse {
    /// Matching transaction summaries.
    #[serde(default)]
    pub transactions: Vec<TransactionSummary>,
    /// Total count matching filters.
    #[serde(default)]
    pub count: u64,
    /// Page limit applied.
    #[serde(default)]
    pub limit: u32,
    /// Pagination offset applied.
    #[serde(default)]
    pub offset: u32,
    /// Filter tags applied.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Lifecycle events emitted by [`crate::PaymentInstance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentEvent {
    /// Payment accepted and in flight (`pending`, `processing`, or `on_hold`).
    Processing,
    /// Payment completed successfully (terminal).
    Success,
    /// Payment failed (terminal).
    Failed,
    /// Payment cancelled (terminal).
    Cancelled,
    /// Initiation failure or lifecycle error (terminal).
    Error,
}

/// Event payload delivered to [`crate::PaymentInstance`] listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventData {
    /// Which lifecycle event fired.
    pub event: PaymentEvent,
    /// Transaction reference (always present).
    pub reference: String,
    /// Full transaction record on terminal status events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<Transaction>,
    /// Humanized error message on `Error` or `Failed` events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Structured error reason on `Error` events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<SdkErrorReason>,
    /// Optional machine error code on `Error` events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Whether retrying may succeed on `Error` events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    /// ISO 8601 UTC timestamp of when the event was emitted.
    pub timestamp: String,
}

/// Transaction record delivered inside a signed webhook body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookTransactionSnapshot {
    /// Platform transaction UUID.
    pub transaction_id: String,
    /// Merchant reference.
    pub reference: String,
    /// Amount as string, or `None`.
    pub amount: Option<String>,
    /// Currency code, or `None`.
    pub currency: Option<String>,
    /// New transaction status.
    pub status: String,
    /// Previous status before this transition.
    pub previous_status: String,
    /// Transaction type (`collection`, `payout`, etc.).
    pub r#type: Option<String>,
    /// Deprecated `"charge"` alias on collections during migration window.
    #[serde(default)]
    pub legacy_type: Option<String>,
    /// Payment method.
    pub method: Option<String>,
    /// `"test"` or `"live"`.
    pub mode: Option<String>,
    /// Human-readable failure reason.
    pub failure_reason: Option<String>,
    /// Failure category.
    #[serde(default)]
    pub failure_category: Option<String>,
    /// Failure code.
    #[serde(default)]
    pub failure_code: Option<String>,
    /// Underlying operator transaction ID.
    pub operator_tid: Option<String>,
}

/// Top-level webhook delivery envelope (`delivery_id`, `event`, `payload`, `timestamp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookPayload {
    /// Unique delivery ID for idempotency.
    pub delivery_id: String,
    /// Webhook event type (`transaction.successful`, `transaction.failed`, etc.).
    pub event: String,
    /// Transaction snapshot.
    pub payload: WebhookTransactionSnapshot,
    /// ISO 8601 UTC timestamp stamped inside the signed body.
    pub timestamp: String,
}

fn deserialize_i64_or_string<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::Number(n) => Ok(n.as_i64().unwrap_or(0)),
        serde_json::Value::String(s) => Ok(s.parse::<i64>().unwrap_or(0)),
        _ => Ok(0),
    }
}

fn deserialize_string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        _ => Ok(String::new()),
    }
}
