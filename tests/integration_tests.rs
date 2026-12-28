//! Canonical integration test suite (Spec I1-I22).
//!
//! Runs against a live sandbox backend when `NYLONPAY_API_KEY` and
//! `NYLONPAY_API_SECRET` are set in the environment; skips cleanly offline. I21 and
//! I22 are live only: they need `NYLONPAY_TEST_MODE=live`, `NYLONPAY_METRICS_KEY`
//! and `NYLONPAY_METRICS_SECRET`.

use std::collections::BTreeMap;
use std::sync::Arc;

use nylonpay::{
    create_nylon_metrics, create_nylon_pay, CollectPaymentInput, Customer, Destination,
    GetStatusInput, GetTransactionInput, MakePayoutInput, NylonMetricsClient, NylonMetricsConfig,
    NylonPayClient, NylonPayConfig, SdkErrorReason, VerifyPhoneInput,
};
use uuid::Uuid;

fn sandbox_credentials() -> Option<(String, String, Option<String>)> {
    let key = std::env::var("NYLONPAY_API_KEY").ok()?;
    let secret = std::env::var("NYLONPAY_API_SECRET").ok()?;
    if key.trim().is_empty() || secret.trim().is_empty() {
        return None;
    }
    let base_url = std::env::var("NYLONPAY_BASE_URL").ok();
    Some((key, secret, base_url))
}

fn fresh_client(key: String, secret: String, base_url: Option<String>) -> Arc<NylonPayClient> {
    let mut cfg = NylonPayConfig::new(key, secret);
    cfg.base_url = base_url;
    cfg.force = true;
    create_nylon_pay(cfg).expect("valid sandbox config")
}

fn test_phone() -> String {
    std::env::var("NYLONPAY_TEST_PHONE").unwrap_or_else(|_| "+256700000000".into())
}

#[tokio::test]
async fn i1_i2_i3_collect_get_transaction_and_idempotency() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let reference = Uuid::new_v4().to_string();
    let input = CollectPaymentInput {
        amount: 5000,
        currency: "UGX".into(),
        customer: Customer {
            name: "Rust Integration".into(),
            phone_number: test_phone(),
            email: None,
        },
        description: "I1-I3 collect".into(),
        reference: Some(reference.clone()),
        method: None,
        bank: None,
        tags: None,
        metadata: None,
        test_outcome: Some("success".into()),
        prompt: None,
        sms: None,
    };

    let payment = client.collect_payment(input.clone()).await.unwrap();
    assert_eq!(payment.reference(), reference);

    let tx = client
        .get_transaction(GetTransactionInput {
            id: None,
            reference: Some(reference.clone()),
        })
        .await
        .unwrap();
    assert_eq!(tx.reference, reference);

    let replay = client.collect_payment_and_resolve(input).await.unwrap();
    assert_eq!(replay.reference, reference);
}

#[tokio::test]
async fn i4_i5_i6_payout_get_transaction_and_idempotency() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let reference = Uuid::new_v4().to_string();
    let phone = test_phone();
    let input = MakePayoutInput {
        amount: 5000,
        currency: "UGX".into(),
        customer: Customer {
            name: "Rust Recipient".into(),
            phone_number: phone.clone(),
            email: None,
        },
        destination: Destination {
            account_holder_name: "Rust Recipient".into(),
            account_number: phone.clone(),
            bank_name: None,
            phone,
        },
        description: "I4-I6 payout".into(),
        reference: Some(reference.clone()),
        tags: None,
        metadata: None,
        test_outcome: Some("success".into()),
        prompt: None,
    };

    let payout = client.make_payout(input.clone()).await.unwrap();
    assert_eq!(payout.reference(), reference);

    let tx = client
        .get_transaction(GetTransactionInput {
            id: None,
            reference: Some(reference.clone()),
        })
        .await
        .unwrap();
    assert_eq!(tx.reference, reference);

    let replay = client.make_payout_and_resolve(input).await.unwrap();
    assert_eq!(replay.reference, reference);
}

#[tokio::test]
async fn i7_verify_phone() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let res = client
        .verify_phone(VerifyPhoneInput {
            phone_number: test_phone(),
            purpose: None,
        })
        .await
        .unwrap();
    assert!(!res.phone_number.is_empty());
}

#[test]
fn i8_i9_i10_i11_i12_config_validation_and_singleton() {
    assert!(create_nylon_pay(NylonPayConfig::new("", "nps_x")).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new("bad_x", "nps_x")).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new("npk_x", "")).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new("npk_x", "bad_x")).is_err());

    let c1 = create_nylon_pay(NylonPayConfig::new("npk_i12_rust", "nps_i12_rust")).unwrap();
    let c2 = create_nylon_pay(NylonPayConfig::new("npk_i12_rust", "nps_i12_rust")).unwrap();
    assert!(Arc::ptr_eq(&c1, &c2));
}

#[tokio::test]
async fn i13_unknown_reference_returns_not_found() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let err = client
        .get_transaction(GetTransactionInput {
            id: None,
            reference: Some(Uuid::new_v4().to_string()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::NotFound);
}

#[tokio::test]
async fn i14_i14b_sub_minimum_amounts_rejected() {
    let mut cfg = NylonPayConfig::new("npk_test_min_rust", "nps_test_min_rust");
    cfg.base_url = Some("http://127.0.0.1:1".into());
    cfg.force = true;
    let client = create_nylon_pay(cfg).unwrap();

    let err_collect = client
        .collect_payment(CollectPaymentInput {
            amount: 100,
            currency: "UGX".into(),
            customer: Customer {
                name: "Test".into(),
                phone_number: "0771234567".into(),
                email: None,
            },
            description: "below min".into(),
            reference: None,
            method: None,
            bank: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
            sms: None,
        })
        .await
        .err()
        .expect("expected validation error");
    assert_eq!(err_collect.reason, SdkErrorReason::Validation);

    let err_payout = client
        .make_payout(MakePayoutInput {
            amount: 1000,
            currency: "UGX".into(),
            customer: Customer {
                name: "Test".into(),
                phone_number: "0771234567".into(),
                email: None,
            },
            destination: Destination {
                account_holder_name: "Test".into(),
                account_number: "0771234567".into(),
                bank_name: None,
                phone: "0771234567".into(),
            },
            description: "below min".into(),
            reference: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
        })
        .await
        .err()
        .expect("expected validation error");
    assert_eq!(err_payout.reason, SdkErrorReason::Validation);
}

#[tokio::test]
async fn i15_revoked_key_live_only() {
    if std::env::var("NYLONPAY_TEST_MODE").ok().as_deref() != Some("live") {
        return;
    }
    let Ok(key) = std::env::var("NYLONPAY_REVOKED_API_KEY") else {
        return;
    };
    let Ok(secret) = std::env::var("NYLONPAY_REVOKED_API_SECRET") else {
        return;
    };
    let client = fresh_client(key, secret, std::env::var("NYLONPAY_BASE_URL").ok());
    let err = client
        .collect_payment_and_resolve(CollectPaymentInput {
            amount: 500,
            currency: "UGX".into(),
            customer: Customer {
                name: "Test".into(),
                phone_number: test_phone(),
                email: None,
            },
            description: "revoked key".into(),
            reference: None,
            method: None,
            bank: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
            sms: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Auth);
}

#[tokio::test]
async fn i16_unknown_key_yields_auth() {
    let Some((_, _, base_url)) = sandbox_credentials() else {
        return;
    };
    let mut cfg = NylonPayConfig::new(
        "npk_test_unknown_key_0000000000",
        "nps_test_unknown_secret_0000000000",
    );
    cfg.base_url = base_url;
    cfg.force = true;
    cfg.max_retries = Some(0);
    let client = create_nylon_pay(cfg).unwrap();

    let err = client
        .get_status(GetStatusInput {
            reference: Uuid::new_v4().to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Auth);
}

#[tokio::test]
async fn i17_i18_i19_resolve_metadata_roundtrip_and_polling_terminal() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let reference = Uuid::new_v4().to_string();
    let mut metadata = BTreeMap::new();
    metadata.insert("orderId".into(), "ORD-RUST-42".into());

    let resolved = client
        .collect_payment_and_resolve(CollectPaymentInput {
            amount: 5000,
            currency: "UGX".into(),
            customer: Customer {
                name: "Rust Integration".into(),
                phone_number: test_phone(),
                email: None,
            },
            description: "I17-I18 resolve".into(),
            reference: Some(reference.clone()),
            method: None,
            bank: None,
            tags: None,
            metadata: Some(metadata),
            test_outcome: Some("success".into()),
            prompt: None,
            sms: None,
        })
        .await
        .unwrap();
    assert!(!resolved.id.is_empty());
    assert_eq!(resolved.amount, 5000);

    let fetched = client
        .get_transaction(GetTransactionInput {
            id: None,
            reference: Some(reference),
        })
        .await
        .unwrap();
    assert_eq!(
        fetched.metadata.get("orderId").map(String::as_str),
        Some("ORD-RUST-42")
    );

    let payment = client
        .collect_payment(CollectPaymentInput {
            amount: 5000,
            currency: "UGX".into(),
            customer: Customer {
                name: "Rust Integration".into(),
                phone_number: test_phone(),
                email: None,
            },
            description: "I19 poll".into(),
            reference: None,
            method: None,
            bank: None,
            tags: None,
            metadata: None,
            test_outcome: Some("success".into()),
            prompt: None,
            sms: None,
        })
        .await
        .unwrap();
    let final_tx = payment.wait().await.expect("terminal success");
    assert_eq!(final_tx.status, "successful");
}

/// Live only: a metrics key reads the real business it belongs to.
fn live_metrics_key() -> Option<(String, String, Option<String>)> {
    if std::env::var("NYLONPAY_TEST_MODE").ok()? != "live" {
        return None;
    }
    let key = std::env::var("NYLONPAY_METRICS_KEY").ok()?;
    let secret = std::env::var("NYLONPAY_METRICS_SECRET").ok()?;
    Some((key, secret, std::env::var("NYLONPAY_BASE_URL").ok()))
}

fn metrics_client(key: String, secret: String, base_url: Option<String>) -> NylonMetricsClient {
    let mut config = NylonMetricsConfig::new(key, secret);
    config.base_url = base_url;
    create_nylon_metrics(config).expect("valid metrics config")
}

/// The amount as whole 1/10000 units, so balances add up exactly.
fn in_small_units(amount: &str) -> i128 {
    let (whole, decimals) = amount.split_once('.').unwrap_or((amount, ""));
    format!("{whole}{decimals:0<4}")
        .parse()
        .expect("decimal amount")
}

#[tokio::test]
async fn i20_a_sandbox_payment_key_cannot_read_metrics() {
    let Some((key, secret, base_url)) = sandbox_credentials() else {
        return;
    };
    let error = metrics_client(key, secret, base_url)
        .get_metrics()
        .await
        .unwrap_err();
    assert_eq!(error.reason, SdkErrorReason::Auth);
}

#[tokio::test]
async fn i21_account_balances_add_up_to_the_wallet_live_only() {
    let Some((key, secret, base_url)) = live_metrics_key() else {
        return;
    };
    let result = metrics_client(key, secret, base_url)
        .get_metrics()
        .await
        .unwrap();
    assert!(!result.wallets.is_empty());
    for wallet in result.wallets {
        let accounts_total: i128 = wallet
            .accounts
            .iter()
            .map(|account| in_small_units(&account.balance))
            .sum();
        assert_eq!(
            accounts_total,
            in_small_units(&wallet.balance),
            "{}",
            wallet.currency
        );
    }
}

#[tokio::test]
async fn i22_a_metrics_key_moves_no_money_live_only() {
    let Some((key, secret, base_url)) = live_metrics_key() else {
        return;
    };
    let client = fresh_client(key, secret, base_url);
    let customer = Customer {
        name: "Test".into(),
        phone_number: test_phone(),
        email: None,
    };

    let collected = client
        .collect_payment_and_resolve(CollectPaymentInput {
            amount: 1000,
            currency: "UGX".into(),
            customer: customer.clone(),
            description: "metrics key".into(),
            reference: None,
            method: None,
            bank: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
            sms: None,
        })
        .await;
    assert_eq!(collected.unwrap_err().reason, SdkErrorReason::Auth);

    let paid_out = client
        .make_payout_and_resolve(MakePayoutInput {
            amount: 5000,
            currency: "UGX".into(),
            customer,
            destination: Destination {
                account_holder_name: "Test".into(),
                account_number: test_phone(),
                bank_name: None,
                phone: test_phone(),
            },
            description: "metrics key".into(),
            reference: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
        })
        .await;
    assert_eq!(paid_out.unwrap_err().reason, SdkErrorReason::Auth);
}
