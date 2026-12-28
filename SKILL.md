---
name: nylonpay-rust
description: Use the official Nylon Pay Rust SDK (`nylonpay` crate) for collections, payouts, invoices, transactions, phone verification, reading balances and totals, and webhook signature verification.
---

# Nylon Pay Rust SDK Skill

Crate: `nylonpay` (Rust 1.75+, Tokio). Spec: v2.10.0.

## Setup

Use `create_nylon_pay(NylonPayConfig::new(api_key, api_secret))` (thread-safe singleton keyed by `api_key`, `base_url`, and a SHA-256 prefix of `api_secret`; set `force: true` for a fresh instance).

- `api_key` must start with `npk_` (sandbox vs live mode follows from the key).
- `api_secret` must start with `nps_`.
- Default endpoint: `DEFAULT_BASE_URL` (`https://api.nylonpay.com/api/services`), with `LEGACY_BASE_URL` exported alongside it.
- Set `on_error` to handle structured `SdkError` failures instance-wide (`SdkErrorReason::Network` vs `SdkErrorReason::ServicesDown`).

## Operations

- `client.collect_payment(input).await?` -> `PaymentInstance` (`.on(...)`, `.once(...)`, `.off(...)`, `.wait().await`)
- `client.collect_payment_and_resolve(input).await` -> `Result<Transaction, SdkError>`
- `client.make_payout(input).await?` -> `PaymentInstance`
- `client.make_payout_and_resolve(input).await` -> `Result<Transaction, SdkError>`
- `client.get_status(input).await` -> `Result<StatusResponse, SdkError>`
- `client.get_transaction(input).await` -> `Result<Transaction, SdkError>`
- `client.list_transactions(input).await` -> `Result<ListTransactionsResponse, SdkError>`
- `client.get_transactions_by_tag(tag, options).await` -> `Result<ListTransactionsResponse, SdkError>`
- `client.verify_phone(input).await` -> `Result<PhoneVerification, SdkError>`
- `client.create_invoice(input).await` -> `Result<InvoiceResponse, SdkError>`
- `verify_webhook_signature(VerifyWebhookInput { ... })` -> `bool` (accepts `x-nylon-signature-v2` SHA-512 or `x-nylon-signature` SHA-256 over raw `&[u8]`; never panics)

## Metrics

Balances and totals come from a separate client with its own kind of key, type **Metrics (read only)** under API Settings on the dashboard:

```rust
let metrics = create_nylon_metrics(NylonMetricsConfig::new(
    std::env::var("NYLONPAY_METRICS_KEY")?,
    std::env::var("NYLONPAY_METRICS_SECRET")?,
))?;

let result = metrics.get_metrics().await?;
save_balances(&result.wallets, &result.read_at);
```

- Live only. A payment key or a sandbox key on this client returns `SdkErrorReason::Auth`, and so does a metrics key on `create_nylon_pay`.
- One read every 5 minutes for each business. Sooner returns `SdkErrorReason::RateLimit`. Read on a schedule, save the answer, and show the saved copy.
- Amounts are decimal strings such as `"18.75"`. Read them with a decimal type; an `f64` can lose cents.
- An account `status` is `"active"` or `"suspended"` today. Treat any other value as not active.

## Critical Rules

1. Always pass integer amounts (`i64`) in the smallest currency unit. UGX minimums are 500 (collection) and 5000 (payout); other supported currencies (`USD`, `EUR`, `GBP`, `KES`, `TZS`, `RWF`, `CDF`, `XAF`) require at least 1.
2. Always match on `error.reason` (`SdkErrorReason`), never on `error.message`.
3. Pass the **webhook secret** (not `api_secret`) and exact raw request bytes (`&[u8]`) to `verify_webhook_signature`. `Some(0)` means strict zero seconds; opt out only with `Some(DISABLE_FRESHNESS_CHECK)` (`-1`).
4. `PaymentInstance::wait().await` returns `Option<Transaction>` (`Some` on success or delayed early return, `None` on failure/cancellation/timeout/error) and never panics.
