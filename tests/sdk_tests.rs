//! SDK behavior tests: validation, phone normalization, PaymentInstance lifecycle,
//! reachability policy, global on_error, hooks, and all ten operations.

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nylonpay::{
    create_canonical_payload, hmac_sha256_hex, normalize_phone, normalize_sms, resolve_reference,
    AfterHook, BeforeHook, CollectPaymentInput, CollectSms, CreateInvoiceInput, Customer,
    Destination, GetStatusInput, GetTransactionInput, HttpRequest, HttpResponse, HttpTransport,
    HttpTransportError, InvoiceItem, ListTransactionsInput, MakePayoutInput, NylonPayClient,
    NylonPayConfig, OnDelayed, PaymentEvent, SdkErrorReason, SdkHooks, VerifyPhoneInput,
};
use serde_json::{json, Value};

const API_KEY: &str = "npk_test_unit_rust";
const API_SECRET: &str = "nps_test_unit_secret";

type MockFn = Arc<dyn Fn(HttpRequest) -> Result<HttpResponse, HttpTransportError> + Send + Sync>;

struct MockTransport {
    handler: MockFn,
}

#[async_trait]
impl HttpTransport for MockTransport {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        (self.handler)(request)
    }
}

fn signed_response(mut data: Value, nonce: &str) -> Vec<u8> {
    let obj = data.as_object_mut().unwrap();
    obj.insert(
        "_requestNonce".to_string(),
        Value::String(nonce.to_string()),
    );
    let canonical = create_canonical_payload(&Value::Object(obj.clone()));
    let sig = hmac_sha256_hex(API_SECRET.as_bytes(), canonical.as_bytes());
    obj.insert("_responseSignature".to_string(), Value::String(sig));
    serde_json::to_vec(&json!({ "status": true, "data": data })).unwrap()
}

fn valid_collect(reference: Option<String>) -> CollectPaymentInput {
    CollectPaymentInput {
        amount: 5000,
        currency: "UGX".into(),
        customer: Customer {
            name: "Jane Doe".into(),
            phone_number: "0771234567".into(),
            email: None,
        },
        description: "Test order".into(),
        reference,
        method: None,
        bank: None,
        tags: None,
        metadata: None,
        test_outcome: None,
        prompt: None,
        sms: None,
    }
}

#[test]
fn phone_normalization_covers_all_markets_including_congo_leading_zero() {
    assert_eq!(normalize_phone("0771234567", "UGX"), "256771234567");
    assert_eq!(normalize_phone("0710000000", "KES"), "254710000000");
    assert_eq!(normalize_phone("712345678", "TZS"), "255712345678");
    assert_eq!(normalize_phone("0723456789", "RWF"), "250723456789");
    assert_eq!(normalize_phone("0812345678", "CDF"), "243812345678");
    assert_eq!(normalize_phone("06 123 4567", "XAF"), "242061234567");
    assert_eq!(normalize_phone("+254 710 000 000", "KES"), "254710000000");
    assert_eq!(normalize_phone("0771234567", "GBP"), "256771234567");
}

#[test]
fn sms_utf16_counting_and_reference_whole_string_validation() {
    // 80 emoji = 160 UTF-16 code units (valid); 81 emoji = 162 UTF-16 units (rejected)
    let ok_sms = CollectSms {
        message: format!("  {}  ", "😀".repeat(80)),
    };
    let normalized = normalize_sms(Some(&ok_sms)).unwrap().unwrap();
    assert_eq!(normalized.message.encode_utf16().count(), 160);

    let too_long = CollectSms {
        message: "😀".repeat(81),
    };
    assert_eq!(
        normalize_sms(Some(&too_long)).unwrap_err().reason,
        SdkErrorReason::Validation
    );

    // Trailing newline must be rejected (Spec Invariant 32)
    assert!(resolve_reference(Some("550e8400-e29b-41d4-a716-446655440000")).is_ok());
    assert!(resolve_reference(Some("550e8400-e29b-41d4-a716-446655440000\n")).is_err());
    assert!(resolve_reference(Some("not-a-uuid")).is_err());
}

#[tokio::test]
async fn payment_instance_lifecycle_processing_to_success_and_cached_wait() {
    let reference = "550e8400-e29b-41d4-a716-446655440001".to_string();
    let polls = Arc::new(AtomicU32::new(0));
    let polls_clone = Arc::clone(&polls);
    let ref_clone = reference.clone();

    let mut cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    cfg.max_retries = Some(0);
    cfg.max_poll_interval = Some(Duration::from_millis(5));
    let client = NylonPayClient::with_transport(
        cfg,
        Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let env: Value = serde_json::from_str(&req.body).unwrap();
                let action = env["action"].as_str().unwrap();
                let nonce = req.headers.get("x-nylon-nonce").cloned().unwrap();
                let data = match action {
                    "sdk-collect-payment" => json!({ "reference": ref_clone, "status": "pending" }),
                    "sdk-get-status" => {
                        let n = polls_clone.fetch_add(1, Ordering::SeqCst);
                        let st = if n == 0 { "processing" } else { "successful" };
                        json!({ "id": "tx-1", "reference": ref_clone, "status": st, "amount": 5000, "currency": "UGX" })
                    }
                    "sdk-get-transaction" => json!({
                        "id": "tx-1",
                        "reference": ref_clone,
                        "status": "successful",
                        "amount": 5000,
                        "currency": "UGX",
                        "operatorTid": "OP-999"
                    }),
                    _ => json!({}),
                };
                Ok(HttpResponse {
                    status: 200,
                    body: signed_response(data, &nonce),
                })
            }),
        }),
    )
    .unwrap();

    let events: Arc<Mutex<Vec<PaymentEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev1 = Arc::clone(&events);
    let ev2 = Arc::clone(&events);

    let payment = client
        .collect_payment(valid_collect(Some(reference.clone())))
        .await
        .unwrap();
    payment.on(PaymentEvent::Processing, move |e| {
        ev1.lock().unwrap().push(e.event);
    });
    payment.once(PaymentEvent::Success, move |e| {
        ev2.lock().unwrap().push(e.event);
    });

    let tx = payment.wait().await.expect("expected success transaction");
    assert_eq!(tx.id, "tx-1");
    assert_eq!(tx.operator_tid.as_deref(), Some("OP-999"));
    assert_eq!(
        *events.lock().unwrap(),
        vec![PaymentEvent::Processing, PaymentEvent::Success]
    );

    // Waiting after terminal returns cached transaction immediately
    let tx_again = payment.wait().await.unwrap();
    assert_eq!(tx_again.id, "tx-1");
}

#[tokio::test]
async fn payment_instance_delayed_return_and_reference_mismatch() {
    let reference = "550e8400-e29b-41d4-a716-446655440002".to_string();
    let ref_clone = reference.clone();

    let mut cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    cfg.max_retries = Some(0);
    cfg.on_delayed = OnDelayed::Return;
    let client = NylonPayClient::with_transport(
        cfg,
        Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let env: Value = serde_json::from_str(&req.body).unwrap();
                let action = env["action"].as_str().unwrap();
                let nonce = req.headers.get("x-nylon-nonce").cloned().unwrap();
                let data = if action == "sdk-collect-payment" {
                    json!({ "reference": ref_clone, "status": "pending" })
                } else {
                    json!({
                        "id": "tx-del",
                        "reference": ref_clone,
                        "status": "processing",
                        "amount": 5000,
                        "currency": "UGX",
                        "delayed": true
                    })
                };
                Ok(HttpResponse {
                    status: 200,
                    body: signed_response(data, &nonce),
                })
            }),
        }),
    )
    .unwrap();

    let payment = client
        .collect_payment(valid_collect(Some(reference)))
        .await
        .unwrap();
    let tx = payment.wait().await.unwrap();
    assert_eq!(tx.delayed, Some(true));
    assert_eq!(tx.status, "processing");

    // Reference mismatch emits error and wait returns None
    let mut mismatch_cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    mismatch_cfg.max_retries = Some(0);
    let mismatch_ref = "550e8400-e29b-41d4-a716-446655440003".to_string();
    let m_clone = mismatch_ref.clone();
    let mismatch_client = NylonPayClient::with_transport(
        mismatch_cfg,
        Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let env: Value = serde_json::from_str(&req.body).unwrap();
                let action = env["action"].as_str().unwrap();
                let nonce = req.headers.get("x-nylon-nonce").cloned().unwrap();
                let resp_ref = if action == "sdk-collect-payment" {
                    m_clone.as_str()
                } else {
                    "other-ref"
                };
                Ok(HttpResponse {
                    status: 200,
                    body: signed_response(
                        json!({ "reference": resp_ref, "status": "pending" }),
                        &nonce,
                    ),
                })
            }),
        }),
    )
    .unwrap();

    let error_reason: Arc<Mutex<Option<SdkErrorReason>>> = Arc::new(Mutex::new(None));
    let er_clone = Arc::clone(&error_reason);
    let p2 = mismatch_client
        .collect_payment(valid_collect(Some(mismatch_ref)))
        .await
        .unwrap();
    p2.on(PaymentEvent::Error, move |e| {
        *er_clone.lock().unwrap() = e.reason;
    });
    assert!(p2.wait().await.is_none());
    assert_eq!(
        *error_reason.lock().unwrap(),
        Some(SdkErrorReason::Internal)
    );
}

#[tokio::test]
async fn reachability_policy_and_global_on_error() {
    let clock_ms = Arc::new(AtomicI64::new(1_700_000_000_000));
    let calls = Arc::new(AtomicU32::new(0));
    let server_up = Arc::new(Mutex::new(false));
    let reported: Arc<Mutex<Vec<SdkErrorReason>>> = Arc::new(Mutex::new(Vec::new()));

    let calls_c = Arc::clone(&calls);
    let up_c = Arc::clone(&server_up);
    let rep_c = Arc::clone(&reported);
    let clock_c = Arc::clone(&clock_ms);

    let mut cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    cfg.max_retries = Some(0);
    cfg.on_error = Some(Arc::new(move |err| {
        rep_c.lock().unwrap().push(err.reason);
        panic!("handler panic must be contained");
    }));

    let client = NylonPayClient::with_test_clock(
        cfg,
        Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                calls_c.fetch_add(1, Ordering::SeqCst);
                if !*up_c.lock().unwrap() {
                    return Ok(HttpResponse {
                        status: 503,
                        body: b"gateway down".to_vec(),
                    });
                }
                if req.body == "{}" {
                    return Ok(HttpResponse {
                        status: 400,
                        body: br#"{"status":false,"message":"probe ok"}"#.to_vec(),
                    });
                }
                let nonce = req.headers.get("x-nylon-nonce").cloned().unwrap();
                Ok(HttpResponse {
                    status: 200,
                    body: signed_response(
                        json!({ "reference": "r-1", "status": "successful" }),
                        &nonce,
                    ),
                })
            }),
        }),
        Arc::new(move || clock_c.load(Ordering::SeqCst)),
        Duration::from_secs(300),
        Duration::from_secs(15),
    )
    .unwrap();

    // 1. Initial call hits 503 -> SERVICES_DOWN
    let e1 = client
        .get_status(GetStatusInput {
            reference: "r-1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(e1.reason, SdkErrorReason::ServicesDown);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Within 15s pause: blocked without network I/O, still notifies on_error
    clock_ms.fetch_add(5_000, Ordering::SeqCst);
    let e2 = client
        .get_status(GetStatusInput {
            reference: "r-1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(e2.reason, SdkErrorReason::ServicesDown);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(reported.lock().unwrap().len(), 2);

    // 3. After 15s pause when server recovers: sends {} probe then signed call
    clock_ms.fetch_add(16_000, Ordering::SeqCst);
    *server_up.lock().unwrap() = true;
    let ok = client
        .get_status(GetStatusInput {
            reference: "r-1".into(),
        })
        .await
        .unwrap();
    assert_eq!(ok.status, "successful");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn hooks_and_all_remaining_operations() {
    let hook_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let wire_desc = Arc::new(Mutex::new(String::new()));
    let after_raw_desc = Arc::new(Mutex::new(String::new()));

    let he_c = Arc::clone(&hook_errors);
    let wd_c = Arc::clone(&wire_desc);
    let ard_c = Arc::clone(&after_raw_desc);

    let mut cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    cfg.max_retries = Some(0);
    cfg.hooks = Some(SdkHooks {
        before_collect: Some(BeforeHook {
            enabled: true,
            func: Arc::new(|mut input| {
                Box::pin(async move {
                    input.description = "Hooked description".into();
                    Ok(Some(input))
                })
            }),
            on_error: Arc::new(|_| {}),
        }),
        after_collect: Some(AfterHook {
            enabled: true,
            func: Arc::new(move |_res, inp| {
                let ard = Arc::clone(&ard_c);
                Box::pin(async move {
                    *ard.lock().unwrap() = inp.raw.description;
                    Err("after hook error".into())
                })
            }),
            on_error: Arc::new(move |msg| {
                he_c.lock().unwrap().push(msg);
            }),
        }),
        before_payout: None,
        after_payout: None,
    });

    let client = NylonPayClient::with_transport(
        cfg,
        Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let env: Value = serde_json::from_str(&req.body).unwrap();
                let action = env["action"].as_str().unwrap();
                let nonce = req.headers.get("x-nylon-nonce").cloned().unwrap();
                let data = match action {
                    "sdk-collect-payment-and-resolve" => {
                        *wd_c.lock().unwrap() =
                            env["payload"]["description"].as_str().unwrap().to_string();
                        json!({
                            "id": "tx-c",
                            "reference": env["payload"]["reference"],
                            "status": "successful",
                            "amount": 5000,
                            "currency": "UGX"
                        })
                    }
                    "sdk-make-payout-and-resolve" => json!({
                        "id": "tx-p",
                        "reference": env["payload"]["reference"],
                        "status": "successful",
                        "amount": 6000,
                        "currency": "UGX"
                    }),
                    "sdk-list-transactions" => json!({
                        "transactions": [{
                            "id": "t1",
                            "reference": "r1",
                            "amount": 5000,
                            "currency": "UGX",
                            "status": "successful",
                            "type": "collection",
                            "mode": "test",
                            "tags": ["vip"],
                            "createdAt": "2026-06-01T00:00:00Z",
                            "updatedAt": "2026-06-01T00:00:01Z"
                        }],
                        "count": 1,
                        "limit": 10,
                        "offset": 0,
                        "tags": ["vip"]
                    }),
                    "sdk-create-invoice" => json!({
                        "id": "inv-1",
                        "invoiceNumber": "INV-001",
                        "paymentLink": "https://nylonpay.com/invoices/INV-001",
                        "amount": "5000",
                        "currency": "UGX",
                        "status": "pending"
                    }),
                    "sdk-verify-phone" => json!({
                        "phoneNumber": env["payload"]["phoneNumber"],
                        "customerName": "Jane Doe",
                        "verified": true
                    }),
                    _ => json!({}),
                };
                Ok(HttpResponse {
                    status: 200,
                    body: signed_response(data, &nonce),
                })
            }),
        }),
    )
    .unwrap();

    let tx = client
        .collect_payment_and_resolve(valid_collect(None))
        .await
        .unwrap();
    assert_eq!(tx.status, "successful");
    assert_eq!(*wire_desc.lock().unwrap(), "Hooked description");
    assert_eq!(*after_raw_desc.lock().unwrap(), "Test order");
    assert_eq!(*hook_errors.lock().unwrap(), vec!["after hook error"]);

    let payout = client
        .make_payout_and_resolve(MakePayoutInput {
            amount: 6000,
            currency: "UGX".into(),
            customer: Customer {
                name: "Jane".into(),
                phone_number: "0771234567".into(),
                email: None,
            },
            destination: Destination {
                account_holder_name: "Jane".into(),
                account_number: "0771234567".into(),
                bank_name: None,
                phone: "0771234567".into(),
            },
            description: "Payout".into(),
            reference: None,
            tags: None,
            metadata: None,
            test_outcome: None,
            prompt: None,
        })
        .await
        .unwrap();
    assert_eq!(payout.id, "tx-p");

    let list = client
        .get_transactions_by_tag(
            "vip",
            Some(ListTransactionsInput {
                limit: Some(10),
                ..ListTransactionsInput::default()
            }),
        )
        .await
        .unwrap();
    assert_eq!(list.count, 1);

    let inv = client
        .create_invoice(CreateInvoiceInput {
            amount: 5000,
            currency: "UGX".into(),
            customer_email: "jane@example.com".into(),
            customer_name: Some("Jane".into()),
            customer_phone: None,
            description: Some("Invoice".into()),
            due_date: None,
            items: Some(vec![InvoiceItem {
                name: "Widget".into(),
                quantity: 2,
                unit_price: 2500,
            }]),
            merchant_reference: Some("INV-NON-UUID".into()),
            tags: None,
            metadata: None,
        })
        .await
        .unwrap();
    assert_eq!(inv.id, "inv-1");

    let phone = client
        .verify_phone(VerifyPhoneInput {
            phone_number: "0771234567".into(),
            purpose: Some("payout".into()),
        })
        .await
        .unwrap();
    assert!(phone.verified);
    assert_eq!(phone.customer_name, "Jane Doe");

    // getTransaction without id or reference fails validation
    let err = client
        .get_transaction(GetTransactionInput::default())
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Validation);
}
