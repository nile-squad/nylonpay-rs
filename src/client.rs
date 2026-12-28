//! Nylon Pay SDK client and thread-safe singleton factory.

use std::collections::HashMap;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::errors::{SdkError, SdkErrorReason};
use crate::payment_instance::{
    compute_poll_interval, is_terminal_status, PaymentInstance, PaymentInstanceParams,
    StatusFetcher, TransactionFetcher,
};
use crate::reachability::{ClockFn, ReachabilityTracker};
use crate::transport::{HttpTransport, ReqwestTransport, Transport};
use crate::types::{
    AfterHook, AfterHookInput, BeforeHook, CollectPaymentInput, CreateInvoiceInput, GetStatusInput,
    GetTransactionInput, HookResult, InvoiceResponse, ListTransactionsInput,
    ListTransactionsResponse, MakePayoutInput, NylonPayConfig, OnDelayed, PhoneVerification,
    SdkHooks, StatusResponse, Transaction, VerifyPhoneInput,
};
use crate::validation::{
    is_valid_phone_format, normalize_phone, prepare_collect_input, prepare_invoice_input,
    prepare_payout_input,
};
use crate::webhook::{verify_webhook_signature, VerifyWebhookInput};

static INSTANCE_CACHE: OnceLock<Mutex<HashMap<String, Arc<NylonPayClient>>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, Arc<NylonPayClient>>> {
    INSTANCE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(config: &NylonPayConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(config.api_secret.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!(
        "{}:{}:{}",
        config.api_key,
        config.resolved_base_url(),
        &digest[..16]
    )
}

/// Both clients run this before anything is built, so a swapped or missing variable
/// fails at start-up and not on the first request.
pub(crate) fn validate_config(config: &NylonPayConfig) -> Result<(), SdkError> {
    if config.api_key.trim().is_empty() {
        return Err(SdkError::validation("apiKey is required"));
    }
    if !config.api_key.starts_with("npk_") {
        return Err(SdkError::validation("apiKey must start with \"npk_\""));
    }
    if config.api_secret.trim().is_empty() {
        return Err(SdkError::validation("apiSecret is required"));
    }
    if !config.api_secret.starts_with("nps_") {
        return Err(SdkError::validation("apiSecret must start with \"nps_\""));
    }
    Ok(())
}

/// Create or return the cached thread-safe [`NylonPayClient`] singleton for the
/// given `(api_key, sha256(api_secret), base_url)` tuple (Spec Invariant 27, S13, I12).
///
/// Set `config.force = true` to bypass the cache and construct a fresh client.
pub fn create_nylon_pay(config: NylonPayConfig) -> Result<Arc<NylonPayClient>, SdkError> {
    validate_config(&config)?;
    let key = cache_key(&config);

    let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
    if !config.force {
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
    }

    let http = Arc::new(ReqwestTransport::new()?);
    let client = Arc::new(NylonPayClient::with_internals(
        config,
        http,
        ReachabilityTracker::new(),
        true,
        Duration::from_millis(15),
    )?);
    guard.insert(key, Arc::clone(&client));
    Ok(client)
}

/// Nylon Pay SDK client exposing all ten payment operations plus webhook verification.
pub struct NylonPayClient {
    base_url: String,
    transport: Arc<Transport>,
    max_poll_interval: Duration,
    max_poll_duration: Option<Duration>,
    max_poll_attempts: Option<u32>,
    on_delayed: OnDelayed,
    hooks: Option<SdkHooks>,
    instance_start_delay: Duration,
}

impl fmt::Debug for NylonPayClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NylonPayClient")
            .field("base_url", &self.base_url)
            .field("on_delayed", &self.on_delayed)
            .finish()
    }
}

impl NylonPayClient {
    /// Construct a client with a custom [`HttpTransport`] (useful for unit tests
    /// and custom HTTP stacks).
    pub fn with_transport(
        config: NylonPayConfig,
        http: Arc<dyn HttpTransport>,
    ) -> Result<Arc<Self>, SdkError> {
        Ok(Arc::new(Self::with_internals(
            config,
            http,
            ReachabilityTracker::new(),
            false,
            Duration::from_millis(15),
        )?))
    }

    /// Construct a client with custom HTTP transport and deterministic clock for tests.
    pub fn with_test_clock(
        config: NylonPayConfig,
        http: Arc<dyn HttpTransport>,
        now_ms: ClockFn,
        fresh_window: Duration,
        recheck_pause: Duration,
    ) -> Result<Arc<Self>, SdkError> {
        Ok(Arc::new(Self::with_internals(
            config,
            http,
            ReachabilityTracker::with_clock(now_ms, fresh_window, recheck_pause),
            false,
            Duration::from_millis(15),
        )?))
    }

    fn with_internals(
        config: NylonPayConfig,
        http: Arc<dyn HttpTransport>,
        reachability: ReachabilityTracker,
        backoff_enabled: bool,
        instance_start_delay: Duration,
    ) -> Result<Self, SdkError> {
        validate_config(&config)?;
        let base_url = config.resolved_base_url().to_string();
        let transport = Arc::new(Transport::new(&config, http, reachability, backoff_enabled));
        Ok(Self {
            base_url,
            transport,
            max_poll_interval: config.resolved_max_poll_interval(),
            max_poll_duration: config.max_poll_duration,
            max_poll_attempts: config.max_poll_attempts,
            on_delayed: config.on_delayed,
            hooks: config.hooks,
            instance_start_delay,
        })
    }

    /// Initiate a payment collection and return an event-driven [`PaymentInstance`].
    ///
    /// Validation errors return `Err(SdkError)` immediately without network I/O.
    /// Server-side initiation errors return `Ok(PaymentInstance)` whose `error`
    /// event fires with the failure details (Spec Invariant 17).
    pub async fn collect_payment(
        self: &Arc<Self>,
        input: CollectPaymentInput,
    ) -> Result<PaymentInstance, SdkError> {
        let mut prepared = prepare_collect_input(&input)?;
        if let Some(mutated) = run_before_hook(
            self.hooks.as_ref().and_then(|h| h.before_collect.as_ref()),
            prepared.clone(),
        )
        .await
        {
            let mut merged = mutated;
            if merged.reference.as_deref().unwrap_or("").is_empty() {
                merged.reference = prepared.reference.clone();
            }
            prepared = prepare_collect_input(&merged)?;
        }

        let reference = prepared.reference.clone().unwrap_or_default();
        let payload = serde_json::to_value(&prepared)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;

        match self.transport.execute("sdk-collect-payment", payload).await {
            Ok(data) => {
                let tx = decode_transaction(data, &reference);
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_collect.as_ref()),
                    HookResult::Ok {
                        reference: tx.reference.clone(),
                        status: tx.status.clone(),
                    },
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                let initial_tx = if is_terminal_status(&tx.status) {
                    Some(tx.clone())
                } else {
                    None
                };
                Ok(self.spawn_payment_instance(tx.reference, tx.status, initial_tx, None))
            }
            Err(err) => {
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_collect.as_ref()),
                    HookResult::Err(err.clone()),
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                Ok(self.spawn_payment_instance(reference, "pending".to_string(), None, Some(err)))
            }
        }
    }

    /// Initiate a collection and block until the transaction reaches a terminal state.
    pub async fn collect_payment_and_resolve(
        &self,
        input: CollectPaymentInput,
    ) -> Result<Transaction, SdkError> {
        let mut prepared = prepare_collect_input(&input)?;
        if let Some(mutated) = run_before_hook(
            self.hooks.as_ref().and_then(|h| h.before_collect.as_ref()),
            prepared.clone(),
        )
        .await
        {
            let mut merged = mutated;
            if merged.reference.as_deref().unwrap_or("").is_empty() {
                merged.reference = prepared.reference.clone();
            }
            prepared = prepare_collect_input(&merged)?;
        }

        let reference = prepared.reference.clone().unwrap_or_default();
        let payload = serde_json::to_value(&prepared)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;

        let res = self
            .transport
            .execute("sdk-collect-payment-and-resolve", payload)
            .await;

        match res {
            Ok(data) => {
                let tx = decode_transaction(data, &reference);
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_collect.as_ref()),
                    HookResult::Ok {
                        reference: tx.reference.clone(),
                        status: tx.status.clone(),
                    },
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                self.finish_resolve(tx, &reference).await
            }
            Err(err) => {
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_collect.as_ref()),
                    HookResult::Err(err.clone()),
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                Err(err)
            }
        }
    }

    /// Initiate a payout and return an event-driven [`PaymentInstance`].
    pub async fn make_payout(
        self: &Arc<Self>,
        input: MakePayoutInput,
    ) -> Result<PaymentInstance, SdkError> {
        let mut prepared = prepare_payout_input(&input)?;
        if let Some(mutated) = run_before_hook(
            self.hooks.as_ref().and_then(|h| h.before_payout.as_ref()),
            prepared.clone(),
        )
        .await
        {
            let mut merged = mutated;
            if merged.reference.as_deref().unwrap_or("").is_empty() {
                merged.reference = prepared.reference.clone();
            }
            prepared = prepare_payout_input(&merged)?;
        }

        let reference = prepared.reference.clone().unwrap_or_default();
        let payload = payout_wire_value(&prepared)?;

        match self.transport.execute("sdk-make-payout", payload).await {
            Ok(data) => {
                let tx = decode_transaction(data, &reference);
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_payout.as_ref()),
                    HookResult::Ok {
                        reference: tx.reference.clone(),
                        status: tx.status.clone(),
                    },
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                let initial_tx = if is_terminal_status(&tx.status) {
                    Some(tx.clone())
                } else {
                    None
                };
                Ok(self.spawn_payment_instance(tx.reference, tx.status, initial_tx, None))
            }
            Err(err) => {
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_payout.as_ref()),
                    HookResult::Err(err.clone()),
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                Ok(self.spawn_payment_instance(reference, "pending".to_string(), None, Some(err)))
            }
        }
    }

    /// Initiate a payout and block until the transaction reaches a terminal state.
    pub async fn make_payout_and_resolve(
        &self,
        input: MakePayoutInput,
    ) -> Result<Transaction, SdkError> {
        let mut prepared = prepare_payout_input(&input)?;
        if let Some(mutated) = run_before_hook(
            self.hooks.as_ref().and_then(|h| h.before_payout.as_ref()),
            prepared.clone(),
        )
        .await
        {
            let mut merged = mutated;
            if merged.reference.as_deref().unwrap_or("").is_empty() {
                merged.reference = prepared.reference.clone();
            }
            prepared = prepare_payout_input(&merged)?;
        }

        let reference = prepared.reference.clone().unwrap_or_default();
        let payload = payout_wire_value(&prepared)?;

        let res = self
            .transport
            .execute("sdk-make-payout-and-resolve", payload)
            .await;

        match res {
            Ok(data) => {
                let tx = decode_transaction(data, &reference);
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_payout.as_ref()),
                    HookResult::Ok {
                        reference: tx.reference.clone(),
                        status: tx.status.clone(),
                    },
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                self.finish_resolve(tx, &reference).await
            }
            Err(err) => {
                run_after_hook(
                    self.hooks.as_ref().and_then(|h| h.after_payout.as_ref()),
                    HookResult::Err(err.clone()),
                    AfterHookInput {
                        wire: prepared,
                        raw: input,
                    },
                )
                .await;
                Err(err)
            }
        }
    }

    /// Perform a one-shot status lookup by transaction reference.
    pub async fn get_status(&self, input: GetStatusInput) -> Result<StatusResponse, SdkError> {
        if input.reference.trim().is_empty() {
            return Err(SdkError::validation("reference is required"));
        }
        let payload = json!({ "reference": input.reference });
        let data = self.transport.execute("sdk-get-status", payload).await?;
        serde_json::from_value(data).map_err(|_| {
            SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            )
        })
    }

    /// Fetch the full transaction record by platform `id` or merchant `reference`.
    pub async fn get_transaction(
        &self,
        input: GetTransactionInput,
    ) -> Result<Transaction, SdkError> {
        let has_id = input.id.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_ref = input
            .reference
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_id && !has_ref {
            return Err(SdkError::validation("id or reference is required"));
        }

        let fallback = input
            .reference
            .clone()
            .or_else(|| input.id.clone())
            .unwrap_or_default();
        let payload = serde_json::to_value(&input)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
        let data = self
            .transport
            .execute("sdk-get-transaction", payload)
            .await?;
        Ok(decode_transaction(data, &fallback))
    }

    /// List transactions with optional tag, status, type, date, and pagination filters.
    pub async fn list_transactions(
        &self,
        input: Option<ListTransactionsInput>,
    ) -> Result<ListTransactionsResponse, SdkError> {
        let filters = input.unwrap_or_default();
        if let Some(limit) = filters.limit {
            if !(1..=100).contains(&limit) {
                return Err(SdkError::validation("limit must be between 1 and 100"));
            }
        }
        let payload = serde_json::to_value(&filters)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
        let data = self
            .transport
            .execute("sdk-list-transactions", payload)
            .await?;
        serde_json::from_value(data).map_err(|_| {
            SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            )
        })
    }

    /// Shorthand for filtering transactions by a single tag.
    pub async fn get_transactions_by_tag(
        &self,
        tag: impl Into<String>,
        options: Option<ListTransactionsInput>,
    ) -> Result<ListTransactionsResponse, SdkError> {
        let tag_str = tag.into();
        if tag_str.trim().is_empty() {
            return Err(SdkError::validation("tag is required"));
        }
        let mut filters = options.unwrap_or_default();
        filters.tags = Some(vec![tag_str]);
        self.list_transactions(Some(filters)).await
    }

    /// Pre-validate a phone number with the provider and retrieve the registered name.
    pub async fn verify_phone(
        &self,
        input: VerifyPhoneInput,
    ) -> Result<PhoneVerification, SdkError> {
        if input.phone_number.trim().is_empty() {
            return Err(SdkError::validation("phoneNumber is required"));
        }
        let normalized = normalize_phone(&input.phone_number, "UGX");
        if !is_valid_phone_format(&normalized) {
            return Err(SdkError::validation(format!(
                "Invalid phone number format: {}",
                input.phone_number
            )));
        }
        if let Some(purpose) = &input.purpose {
            if !matches!(purpose.as_str(), "collection" | "payout") {
                return Err(SdkError::validation(
                    "purpose must be \"collection\" or \"payout\"",
                ));
            }
        }

        let mut body = serde_json::Map::new();
        body.insert("phoneNumber".to_string(), Value::String(normalized.clone()));
        if let Some(purpose) = input.purpose {
            body.insert("purpose".to_string(), Value::String(purpose));
        }

        let data = self
            .transport
            .execute("sdk-verify-phone", Value::Object(body))
            .await?;

        let verified = data
            .get("verified")
            .and_then(Value::as_bool)
            .or_else(|| data.get("valid").and_then(Value::as_bool))
            .unwrap_or(false);
        let customer_name = data
            .get("customerName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        Ok(PhoneVerification {
            phone_number: normalized,
            customer_name,
            verified,
        })
    }

    /// Create a hosted invoice and email the payment link to the customer.
    pub async fn create_invoice(
        &self,
        input: CreateInvoiceInput,
    ) -> Result<InvoiceResponse, SdkError> {
        let prepared = prepare_invoice_input(&input)?;
        let payload = serde_json::to_value(&prepared)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
        let data = self
            .transport
            .execute("sdk-create-invoice", payload)
            .await?;
        let mut resp: InvoiceResponse = serde_json::from_value(data).map_err(|_| {
            SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            )
        })?;
        if resp.payment_link.is_empty() {
            if let Some(url) = &resp.url {
                resp.payment_link = url.clone();
            }
        }
        if resp.url.is_none() && !resp.payment_link.is_empty() {
            resp.url = Some(resp.payment_link.clone());
        }
        Ok(resp)
    }

    /// Verify a webhook delivery signature. Delegates to [`verify_webhook_signature`].
    pub fn verify_webhook_signature(&self, input: VerifyWebhookInput<'_>) -> bool {
        verify_webhook_signature(input)
    }

    fn spawn_payment_instance(
        self: &Arc<Self>,
        reference: String,
        initial_status: String,
        initial_transaction: Option<Transaction>,
        initial_error: Option<SdkError>,
    ) -> PaymentInstance {
        let client_for_status = Arc::clone(self);
        let get_status: StatusFetcher = Arc::new(move |r: String| {
            let c = Arc::clone(&client_for_status);
            Box::pin(async move { c.get_status(GetStatusInput { reference: r }).await })
        });

        let client_for_tx = Arc::clone(self);
        let get_transaction: TransactionFetcher = Arc::new(move |r: String| {
            let c = Arc::clone(&client_for_tx);
            Box::pin(async move {
                c.get_transaction(GetTransactionInput {
                    id: None,
                    reference: Some(r),
                })
                .await
            })
        });

        PaymentInstance::spawn(PaymentInstanceParams {
            reference,
            initial_status,
            initial_transaction,
            initial_error,
            get_status,
            get_transaction,
            base_poll_interval: self.max_poll_interval,
            max_poll_duration: self.max_poll_duration,
            max_poll_attempts: self.max_poll_attempts,
            on_delayed: self.on_delayed,
            start_delay: self.instance_start_delay,
        })
    }

    async fn finish_resolve(
        &self,
        initial: Transaction,
        reference: &str,
    ) -> Result<Transaction, SdkError> {
        if is_terminal_status(&initial.status) {
            return Ok(initial);
        }
        if initial.delayed == Some(true) && self.on_delayed == OnDelayed::Return {
            return Ok(initial);
        }

        let start = Instant::now();
        let mut attempts: u32 = 0;

        loop {
            if let Some(max_attempts) = self.max_poll_attempts {
                if attempts >= max_attempts {
                    let err = SdkError::new(
                        SdkErrorReason::Timeout,
                        "Timed out waiting for the transaction status to update",
                        true,
                    );
                    self.transport.report_error(&err);
                    return Err(err);
                }
            }
            if let Some(max_duration) = self.max_poll_duration {
                if start.elapsed() >= max_duration {
                    let err = SdkError::new(
                        SdkErrorReason::Timeout,
                        "Timed out waiting for the transaction status to update",
                        true,
                    );
                    self.transport.report_error(&err);
                    return Err(err);
                }
            }

            attempts += 1;
            let status = self
                .get_status(GetStatusInput {
                    reference: reference.to_string(),
                })
                .await?;

            if is_terminal_status(&status.status) {
                return match self
                    .get_transaction(GetTransactionInput {
                        id: None,
                        reference: Some(reference.to_string()),
                    })
                    .await
                {
                    Ok(tx) => Ok(tx),
                    Err(_) => Ok(Transaction {
                        id: status.id,
                        reference: reference.to_string(),
                        amount: status.amount,
                        currency: status.currency,
                        status: status.status,
                        operator_tid: status.operator_tid,
                        failure_reason: status.failure_reason,
                        failure_category: status.failure_category,
                        failure_code: status.failure_code,
                        status_text: status.status_text,
                        updated_at: status.updated_at,
                        delayed: status.delayed,
                        ..Transaction::default()
                    }),
                };
            }

            if status.delayed == Some(true) && self.on_delayed == OnDelayed::Return {
                return Ok(Transaction {
                    id: status.id,
                    reference: reference.to_string(),
                    amount: status.amount,
                    currency: status.currency,
                    status: status.status,
                    operator_tid: status.operator_tid,
                    status_text: status.status_text,
                    updated_at: status.updated_at,
                    delayed: Some(true),
                    ..Transaction::default()
                });
            }

            let interval = compute_poll_interval(start.elapsed(), self.max_poll_interval);
            tokio::time::sleep(interval).await;
        }
    }
}

fn payout_wire_value(prepared: &MakePayoutInput) -> Result<Value, SdkError> {
    let mut val = serde_json::to_value(prepared)
        .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
    if let Some(obj) = val.as_object_mut() {
        let method = if prepared
            .destination
            .bank_name
            .as_deref()
            .is_some_and(|b| !b.trim().is_empty())
        {
            "bank"
        } else {
            "mobileMoney"
        };
        obj.insert("method".to_string(), Value::String(method.to_string()));
    }
    Ok(val)
}

fn decode_transaction(data: Value, fallback_reference: &str) -> Transaction {
    let mut tx: Transaction = serde_json::from_value(data).unwrap_or_default();
    if tx.reference.is_empty() {
        tx.reference = fallback_reference.to_string();
    }
    if tx.status.is_empty() {
        tx.status = "pending".to_string();
    }
    tx
}

async fn run_before_hook<T: Clone>(hook: Option<&BeforeHook<T>>, input: T) -> Option<T> {
    let h = hook?;
    if !h.enabled {
        return None;
    }
    match (h.func)(input).await {
        Ok(mutated) => mutated,
        Err(err) => {
            let _ = catch_unwind(AssertUnwindSafe(|| (h.on_error)(err)));
            None
        }
    }
}

async fn run_after_hook<T>(
    hook: Option<&AfterHook<T>>,
    result: HookResult,
    input: AfterHookInput<T>,
) {
    let Some(h) = hook else {
        return;
    };
    if !h.enabled {
        return;
    }
    if let Err(err) = (h.func)(result, input).await {
        let _ = catch_unwind(AssertUnwindSafe(|| (h.on_error)(err)));
    }
}
