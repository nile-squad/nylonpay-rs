# Nylon Pay Rust SDK

Official Rust SDK for [Nylon Pay](https://nylonpay.com), conforming to the Nylon Pay SDK Spec v2.9.1.

## Requirements

- Rust 1.75+ (2021 edition)
- Tokio async runtime
- Server-side environment only

## Installation

```toml
[dependencies]
nylonpay = "0.1.0"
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
                email: None,
            },
            description: "Order #1234".into(),
            reference: None,
            method: None,
            bank: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
            sms: None,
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
- `verify_webhook_signature` (standalone utility)

## Running Tests

```bash
cargo test
```

Integration tests (`tests/integration_tests.rs`, I1-I19) are skipped unless `NYLONPAY_API_KEY` and `NYLONPAY_API_SECRET` are set in the environment.

## License

MIT. See [LICENSE](./LICENSE).
