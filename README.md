# Nylon Pay Rust SDK

Official Rust SDK for [Nylon Pay](https://nylonpay.com), conforming to the Nylon Pay SDK Spec v2.10.0.

## Requirements

- Rust 1.75+ (2021 edition)
- Tokio async runtime
- Server-side environment only

## Installation

```toml
[dependencies]
nylonpay = "0.2.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Quick Start

```rust
use nylonpay::{
    create_nylon_pay, CollectPaymentInput, Customer, NylonPayConfig, PaymentEvent,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = NylonPayConfig::new(
        std::env::var("NYLONPAY_API_KEY")?,
        std::env::var("NYLONPAY_API_SECRET")?,
    );
    let client = create_nylon_pay(config)?;

    let payment = client
        .collect_payment(CollectPaymentInput {
            amount: 5000,
            currency: "UGX".into(),
            customer: Customer {
                name: "Jane Doe".into(),
                phone_number: "0771234567".into(),
                ..Default::default()
            },
            description: "Order #1234".into(),
            ..Default::default()
        })
        .await?;

    payment.on(PaymentEvent::Processing, |ev| {
        println!("In flight: {}", ev.reference);
    });
    payment.on(PaymentEvent::Success, |ev| {
        println!("Paid: {:?}", ev.transaction);
    });

    if let Some(tx) = payment.wait().await {
        println!("Completed transaction: {}", tx.id);
    }
    Ok(())
}
```

## Metrics

Read your balances and totals from your own system: the same figures as the balance card on your dashboard. Metrics have their own client and their own kind of key. Create the key under **API Settings** on your dashboard, with the type **Metrics (read only)**. Owners and admins can create one, and it is a live key.

```rust
use nylonpay::{create_nylon_metrics, NylonMetricsConfig};

let metrics = create_nylon_metrics(NylonMetricsConfig::new(
    std::env::var("NYLONPAY_METRICS_KEY")?,
    std::env::var("NYLONPAY_METRICS_SECRET")?,
))?;

let result = metrics.get_metrics().await?;
for wallet in &result.wallets {
    println!("{} {}", wallet.currency, wallet.balance);
}
```

**Read once every 5 minutes.** The limit is shared by every metrics key of your business. A request inside that time returns an error with `SdkErrorReason::RateLimit`, and the message says how long to wait. Save the answer and show it from your own system in between.

Each wallet carries:

| Field | Description |
|---|---|
| `country`, `currency` | Which wallet this is |
| `balance` | The balance your dashboard shows for the wallet |
| `net_collected` | What came in, less the fees you paid on it |
| `net_paid_out` | What went out in payouts, with their fees |
| `net_withdrawn` | What you withdrew, with its fees |
| `fees_paid` | Every Nylon Pay fee on the wallet |
| `average_processing_time_ms` | `all`, `successful` and `failed`, in milliseconds. `None` while no payment has finished that way |
| `monthly_limit` | `limit`, `used`, `reached` and `resets_at`. `None` on a wallet with no monthly limit |
| `accounts` | The accounts under the wallet: `id`, `name`, `status`, `currency`, `balance` |

Amounts are decimal strings in the wallet's own currency, for example `"1250000"` or `"18.75"`. Read them with a decimal type such as `rust_decimal::Decimal`; an `f64` can lose cents. The totals cover the life of the wallet. `read_at` on the answer is when the figures were read.

`NylonMetricsConfig` takes `api_key`, `api_secret`, `base_url`, `timeout` and `on_error`, with the same defaults as `NylonPayConfig`. Make the client once, when your app starts, and keep it. `get_metrics` sends one signed request and reports the outcome.

## Webhook Verification

Verify exact raw HTTP body bytes against `x-nylon-signature-v2` (HMAC-SHA-512) or `x-nylon-signature` (HMAC-SHA-256) using your webhook secret (separate from `api_secret`):

```rust
use nylonpay::{verify_webhook_signature, VerifyWebhookInput};

let valid = verify_webhook_signature(VerifyWebhookInput {
    payload: raw_body_bytes,
    signature: header_value,
    secret: &webhook_secret,
    tolerance_seconds: None, // defaults to 300 seconds
});
```

## Operations

- `collect_payment` / `collect_payment_and_resolve`
- `make_payout` / `make_payout_and_resolve`
- `get_status`
- `get_transaction`
- `list_transactions` / `get_transactions_by_tag`
- `verify_phone`
- `create_invoice`
- `get_metrics` (on the client from `create_nylon_metrics`)
- `verify_webhook_signature` (standalone utility)

## Running Tests

```bash
cargo test
```

Integration tests (`tests/integration_tests.rs`, I1-I22) are skipped unless `NYLONPAY_API_KEY` and `NYLONPAY_API_SECRET` are set in the environment. I21 and I22 are live only: they need `NYLONPAY_TEST_MODE=live`, `NYLONPAY_METRICS_KEY` and `NYLONPAY_METRICS_SECRET`.

## License

MIT. See [LICENSE](./LICENSE).
