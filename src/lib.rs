//! Official Rust SDK for the [Nylon Pay](https://nylonpay.com) payment platform.
//!
//! Implements the Nylon Pay SDK Specification v2.10.0 with RFC 8785 (JCS)
//! canonical signing, fail-closed response signature and nonce verification,
//! dual HMAC-SHA-512 (v2) and HMAC-SHA-256 (v1) verification, event-driven
//! [`PaymentInstance`] polling, lifecycle hooks, reachability tracking, and
//! replay-protected webhook verification.

pub mod client;
pub mod crypto;
pub mod errors;
pub mod metrics;
pub mod payment_instance;
pub mod reachability;
pub mod transport;
pub mod types;
pub mod validation;
pub mod webhook;

pub use client::{create_nylon_pay, NylonPayClient};
pub use crypto::{
    constant_time_eq, create_canonical_payload, create_signature, create_signature_payload,
    create_signature_v2, create_timestamp, generate_nonce, hmac_sha256_hex, hmac_sha512_hex,
    verify_response_signature,
};
pub use errors::{parse_error_tail, SdkError, SdkErrorReason};
pub use metrics::{
    create_nylon_metrics, AccountBalance, AverageProcessingTime, MerchantMetrics, MonthlyLimit,
    NylonMetricsClient, NylonMetricsConfig, WalletMetrics,
};
pub use payment_instance::{compute_poll_interval, ListenerId, PaymentInstance};
pub use reachability::{
    REACHABILITY_DOWN_RECHECK, REACHABILITY_PROBE_TIMEOUT, REACHABILITY_SUCCESS_FRESH,
};
pub use transport::{
    HttpRequest, HttpResponse, HttpTransport, HttpTransportError, ReqwestTransport,
};
pub use types::{
    AfterHook, AfterHookInput, BankDetails, BeforeHook, BoxFuture, CollectPaymentInput, CollectSms,
    CreateInvoiceInput, Customer, Destination, EventData, GetStatusInput, GetTransactionInput,
    HookResult, InvoiceItem, InvoiceResponse, ListTransactionsInput, ListTransactionsResponse,
    MakePayoutInput, NylonPayConfig, OnDelayed, PaymentEvent, PhoneVerification, SdkErrorHandler,
    SdkHooks, StatusResponse, Transaction, TransactionSummary, VerifyPhoneInput, WebhookPayload,
    WebhookTransactionSnapshot, DEFAULT_BASE_URL, DEFAULT_MAX_POLL_INTERVAL_MS,
    DEFAULT_MAX_RETRIES, DEFAULT_TIMEOUT_MS, FAILURE_CODES, LEGACY_BASE_URL, MAX_INVOICE_ITEMS,
    MAX_RESPONSE_BYTES, SANDBOX_PROMPTS, SANDBOX_TEST_OUTCOMES, SMS_MESSAGE_MAX_LENGTH,
    SUPPORTED_CURRENCIES, UNREACHABLE_HOST_OFFLINE, UNREACHABLE_NYLON_DOWN,
};
pub use validation::{
    dial_code_for_currency, is_ugx, is_valid_phone_format, normalize_phone, normalize_sms,
    require_whole_amount, resolve_reference, validate_collection_amount, validate_currency,
    validate_payout_amount, validate_sandbox_prompt, validate_tags, validate_test_outcome,
};
pub use webhook::{
    verify_webhook_signature, VerifyWebhookInput, DEFAULT_TOLERANCE_SECONDS,
    DISABLE_FRESHNESS_CHECK,
};
