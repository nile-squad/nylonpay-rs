//! Canonical security test suite (Spec S1-S22) plus v2 HMAC-SHA-512 verification.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use nylonpay::{
    constant_time_eq, create_canonical_payload, create_nylon_pay, create_signature,
    create_signature_v2, generate_nonce, hmac_sha256_hex, hmac_sha512_hex, require_whole_amount,
    verify_response_signature, verify_webhook_signature, GetStatusInput, HttpRequest, HttpResponse,
    HttpTransport, HttpTransportError, NylonMetricsClient, NylonMetricsConfig, NylonPayClient,
    NylonPayConfig, SdkErrorReason, VerifyWebhookInput, DISABLE_FRESHNESS_CHECK,
};
use serde_json::{json, Value};

const API_KEY: &str = "npk_test_security_rust";
const API_SECRET: &str = "nps_test_security_secret";
const WEBHOOK_SECRET: &str = "whsec_test_security_secret";
const FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NONCE: &str = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
const TIMESTAMP: &str = "1718976000000";

type MockFn = Arc<dyn Fn(HttpRequest) -> Result<HttpResponse, HttpTransportError> + Send + Sync>;
type BodyFn = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

struct MockTransport {
    handler: MockFn,
}

#[async_trait]
impl HttpTransport for MockTransport {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        (self.handler)(request)
    }
}

fn signed_response(mut data: Value, nonce: &str, secret: &str) -> Vec<u8> {
    let obj = data.as_object_mut().expect("object");
    obj.insert(
        "_requestNonce".to_string(),
        Value::String(nonce.to_string()),
    );
    let canonical = create_canonical_payload(&Value::Object(obj.clone()));
    let sig = hmac_sha256_hex(secret.as_bytes(), canonical.as_bytes());
    obj.insert("_responseSignature".to_string(), Value::String(sig));
    serde_json::to_vec(&json!({ "status": true, "data": data })).unwrap()
}

fn client_with(
    f: impl Fn(HttpRequest) -> Result<HttpResponse, HttpTransportError> + Send + Sync + 'static,
) -> Arc<NylonPayClient> {
    let mut cfg = NylonPayConfig::new(API_KEY, API_SECRET);
    cfg.base_url = Some("https://unit.test/api/services".to_string());
    cfg.max_retries = Some(0);
    NylonPayClient::with_transport(
        cfg,
        Arc::new(MockTransport {
            handler: Arc::new(f),
        }),
    )
    .unwrap()
}

#[test]
fn s1_request_signature_deterministic_64_hex_and_sensitive_to_every_input() {
    let payload = json!({ "amount": 5000, "currency": "UGX" });
    let s1 = create_signature(FINGERPRINT, NONCE, TIMESTAMP, &payload, API_SECRET);
    let s2 = create_signature(FINGERPRINT, NONCE, TIMESTAMP, &payload, API_SECRET);

    assert_eq!(s1, s2);
    assert_eq!(s1.len(), 64);
    assert!(s1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(
        s1,
        create_signature(
            FINGERPRINT,
            NONCE,
            TIMESTAMP,
            &json!({ "amount": 5001, "currency": "UGX" }),
            API_SECRET
        )
    );
    assert_ne!(
        s1,
        create_signature(FINGERPRINT, NONCE, TIMESTAMP, &payload, "nps_other_secret")
    );
    assert_ne!(
        s1,
        create_signature(
            FINGERPRINT,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            TIMESTAMP,
            &payload,
            API_SECRET
        )
    );
    assert_ne!(
        s1,
        create_signature(FINGERPRINT, NONCE, "1718976000001", &payload, API_SECRET)
    );
}

#[test]
fn s2_canonical_key_order_independent_and_array_order_significant() {
    let a = json!({ "z": 1, "nested": { "b": 2, "a": 1 }, "arr": ["x", "y"] });
    let b = json!({ "arr": ["x", "y"], "nested": { "a": 1, "b": 2 }, "z": 1 });
    let c = json!({ "arr": ["y", "x"], "nested": { "a": 1, "b": 2 }, "z": 1 });

    assert_eq!(
        create_signature(FINGERPRINT, NONCE, TIMESTAMP, &a, API_SECRET),
        create_signature(FINGERPRINT, NONCE, TIMESTAMP, &b, API_SECRET)
    );
    assert_ne!(
        create_signature(FINGERPRINT, NONCE, TIMESTAMP, &a, API_SECRET),
        create_signature(FINGERPRINT, NONCE, TIMESTAMP, &c, API_SECRET)
    );
}

#[test]
fn s3_nonces_are_32_hex_chars_and_unique() {
    let mut seen = HashSet::new();
    for _ in 0..100 {
        let nonce = generate_nonce();
        assert_eq!(nonce.len(), 32);
        assert!(nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(seen.insert(nonce), "duplicate nonce generated");
    }
}

#[tokio::test]
async fn s4_and_s21_fingerprint_stable_64_hex_and_matches_inner_payload_signature() {
    let captured: Arc<Mutex<Vec<HttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let client = client_with(move |req| {
        let nonce = req
            .headers
            .get("x-nylon-nonce")
            .cloned()
            .unwrap_or_default();
        cap_clone.lock().unwrap().push(req);
        Ok(HttpResponse {
            status: 200,
            body: signed_response(
                json!({ "reference": "r-1", "status": "pending" }),
                &nonce,
                API_SECRET,
            ),
        })
    });

    client
        .get_status(GetStatusInput {
            reference: "r-1".into(),
        })
        .await
        .unwrap();
    client
        .get_status(GetStatusInput {
            reference: "r-2".into(),
        })
        .await
        .unwrap();

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);

    let env1: Value = serde_json::from_str(&reqs[0].body).unwrap();
    let env2: Value = serde_json::from_str(&reqs[1].body).unwrap();
    let fp1 = env1["payload"]["_fingerprint"].as_str().unwrap();
    let fp2 = env2["payload"]["_fingerprint"].as_str().unwrap();

    // S4: stable 64-char lowercase hex
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 64);
    assert!(fp1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // S21: inner payload only, NOT envelope
    let nonce1 = reqs[0].headers.get("x-nylon-nonce").unwrap();
    let ts1 = reqs[0].headers.get("x-nylon-timestamp").unwrap();
    let sig1 = reqs[0].headers.get("x-nylon-signature").unwrap();
    let expected_inner = create_signature(fp1, nonce1, ts1, &env1["payload"], API_SECRET);
    let over_envelope = create_signature(fp1, nonce1, ts1, &env1, API_SECRET);

    assert_eq!(sig1, &expected_inner);
    assert_ne!(sig1, &over_envelope);
}

#[test]
fn s5_s6_s7_response_verification_valid_tampered_and_malformed() {
    let data = json!({ "reference": "ref-1", "status": "successful" });
    let sig = hmac_sha256_hex(
        API_SECRET.as_bytes(),
        create_canonical_payload(&data).as_bytes(),
    );

    // S5
    assert!(verify_response_signature(&data, &sig, API_SECRET));
    // S6
    assert!(!verify_response_signature(
        &json!({ "reference": "ref-1", "status": "failed" }),
        &sig,
        API_SECRET
    ));
    assert!(!verify_response_signature(&data, &sig, "nps_wrong"));
    // S7
    assert!(!verify_response_signature(&data, "", API_SECRET));
    assert!(!verify_response_signature(&data, "short", API_SECRET));
    assert!(!verify_response_signature(
        &data,
        &"g".repeat(64),
        API_SECRET
    ));
    let mut flipped = sig.clone();
    let replacement = if flipped.starts_with('a') { "b" } else { "a" };
    flipped.replace_range(0..1, replacement);
    assert!(!verify_response_signature(&data, &flipped, API_SECRET));
}

#[test]
fn s8_webhook_verification_raw_bytes_and_never_panics() {
    let body = json!({
        "delivery_id": "dlv-1",
        "event": "transaction.successful",
        "timestamp": Utc::now().to_rfc3339(),
    })
    .to_string();
    let sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), body.as_bytes());

    assert!(verify_webhook_signature(VerifyWebhookInput {
        payload: body.as_bytes(),
        signature: &sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: format!("{body} ").as_bytes(),
        signature: &sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: body.as_bytes(),
        signature: &sig,
        secret: "whsec_wrong",
        tolerance_seconds: None,
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: body.as_bytes(),
        signature: "not-hex!",
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    let bad_utf8: &[u8] = &[0xFF, 0xFE, 0xFD];
    let bad_utf8_sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), bad_utf8);
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: bad_utf8,
        signature: &bad_utf8_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    let not_json = b"not-json";
    let not_json_sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), not_json);
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: not_json,
        signature: &not_json_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: b"",
        signature: "",
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
}

#[test]
fn s9_constant_time_eq_guards_length_and_equality() {
    assert!(constant_time_eq("abcdef", "abcdef"));
    assert!(!constant_time_eq("abcdef", "abcdeg"));
    assert!(!constant_time_eq("abcdef", "abc"));
}

#[tokio::test]
async fn s10_s11_transport_fail_closed_on_missing_or_invalid_response_signature() {
    // S10: missing _responseSignature
    let missing_client = client_with(|_| {
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({
                "status": true,
                "data": { "reference": "r", "status": "pending" }
            }))
            .unwrap(),
        })
    });
    let err = missing_client
        .get_status(GetStatusInput {
            reference: "r".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Internal);
    assert_eq!(err.message, "Could not verify the server response");

    // S11: wrong secret signature
    let bad_sig_client = client_with(|req| {
        let nonce = req
            .headers
            .get("x-nylon-nonce")
            .cloned()
            .unwrap_or_default();
        Ok(HttpResponse {
            status: 200,
            body: signed_response(
                json!({ "reference": "r", "status": "pending" }),
                &nonce,
                "nps_other",
            ),
        })
    });
    let err_bad = bad_sig_client
        .get_status(GetStatusInput {
            reference: "r".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_bad.reason, SdkErrorReason::Internal);
}

#[test]
fn s12_config_rejects_bad_prefixes() {
    assert!(create_nylon_pay(NylonPayConfig::new("", API_SECRET)).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new("bad_key", API_SECRET)).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new(API_KEY, "")).is_err());
    assert!(create_nylon_pay(NylonPayConfig::new(API_KEY, "bad_secret")).is_err());
}

#[test]
fn s13_secret_redacted_and_singleton_cache_secret_aware() {
    let key = "npk_test_s13_rust_cache";
    let cfg1 = NylonPayConfig::new(key, "nps_alpha_secret");
    let cfg2 = NylonPayConfig::new(key, "nps_alpha_secret");
    let cfg_rotated = NylonPayConfig::new(key, "nps_beta_secret");
    let mut cfg_forced = NylonPayConfig::new(key, "nps_alpha_secret");
    cfg_forced.force = true;

    assert!(!format!("{cfg1:?}").contains("nps_alpha_secret"));

    let c1 = create_nylon_pay(cfg1).unwrap();
    let c2 = create_nylon_pay(cfg2).unwrap();
    let c_rot = create_nylon_pay(cfg_rotated).unwrap();
    let c_force = create_nylon_pay(cfg_forced).unwrap();

    assert!(Arc::ptr_eq(&c1, &c2));
    assert!(!Arc::ptr_eq(&c1, &c_rot));
    assert!(!Arc::ptr_eq(&c1, &c_force));
    assert!(!format!("{c1:?}").contains("nps_alpha_secret"));
}

#[test]
fn s14_s16_s18_webhook_replay_uppercase_and_zero_tolerance() {
    let fresh_body = json!({
        "event": "transaction.successful",
        "timestamp": Utc::now().to_rfc3339(),
    })
    .to_string();
    let fresh_sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), fresh_body.as_bytes());
    assert!(verify_webhook_signature(VerifyWebhookInput {
        payload: fresh_body.as_bytes(),
        signature: &fresh_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    // S16: uppercase hex rejected
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: fresh_body.as_bytes(),
        signature: &fresh_sig.to_ascii_uppercase(),
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    // S14: stale rejected, swapped timestamp rejected, missing timestamp rejected
    let stale_body = json!({
        "event": "transaction.successful",
        "timestamp": (Utc::now() - ChronoDuration::minutes(10)).to_rfc3339(),
    })
    .to_string();
    let stale_sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), stale_body.as_bytes());
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: stale_body.as_bytes(),
        signature: &stale_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: fresh_body.as_bytes(),
        signature: &stale_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
    let no_ts = r#"{"event":"transaction.successful"}"#;
    let no_ts_sig = hmac_sha256_hex(WEBHOOK_SECRET.as_bytes(), no_ts.as_bytes());
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: no_ts.as_bytes(),
        signature: &no_ts_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));

    // S18: 0 means strict, -1 disables, other negative rejects
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: stale_body.as_bytes(),
        signature: &stale_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: Some(0),
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: stale_body.as_bytes(),
        signature: &stale_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: Some(-99),
    }));
    assert!(verify_webhook_signature(VerifyWebhookInput {
        payload: stale_body.as_bytes(),
        signature: &stale_sig,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: Some(DISABLE_FRESHNESS_CHECK),
    }));
}

#[tokio::test]
async fn s15_response_replay_mismatched_or_missing_nonce_rejected() {
    let wrong_nonce_client = client_with(|_| {
        Ok(HttpResponse {
            status: 200,
            body: signed_response(
                json!({ "reference": "r", "status": "successful" }),
                "00000000000000000000000000000000",
                API_SECRET,
            ),
        })
    });
    let err = wrong_nonce_client
        .get_status(GetStatusInput {
            reference: "r".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Internal);
}

#[tokio::test]
async fn s17_oversized_response_rejected_during_read() {
    let oversized_client = client_with(|_| Err(HttpTransportError::BodyTooLarge));
    let err = oversized_client
        .get_status(GetStatusInput {
            reference: "r".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Internal);
    assert_eq!(err.message, "Received an invalid response from the server");
}

#[test]
fn s20_non_integer_amount_rejected() {
    assert_eq!(require_whole_amount(500.0).unwrap(), 500);
    let err = require_whole_amount(500.75).unwrap_err();
    assert_eq!(err.reason, SdkErrorReason::Validation);
    assert!(require_whole_amount(f64::NAN).is_err());
}

#[tokio::test]
async fn s22_metrics_client_is_held_to_the_same_checks() {
    let data = json!({
        "readAt": "2026-12-27T09:30:00.000Z",
        "wallets": [{ "country": "UG", "currency": "UGX", "balance": "1250000" }]
    });
    let unsigned = data.clone();
    let foreign = data.clone();
    let answers: Vec<(&str, BodyFn)> = vec![
        (
            "missing signature",
            Arc::new(move |nonce| {
                let mut data = unsigned.clone();
                data["_requestNonce"] = json!(nonce);
                serde_json::to_vec(&json!({ "status": true, "data": data })).unwrap()
            }),
        ),
        (
            "wrong signature",
            Arc::new(move |nonce| signed_response(data.clone(), nonce, "nps_attacker")),
        ),
        (
            "answer to another request",
            Arc::new(move |_| signed_response(foreign.clone(), &"0".repeat(32), API_SECRET)),
        ),
    ];

    for (name, body_for) in answers {
        let config = NylonMetricsConfig::new(API_KEY, API_SECRET);
        assert!(!format!("{config:?}").contains(API_SECRET));
        let transport = MockTransport {
            handler: Arc::new(move |request| {
                Ok(HttpResponse {
                    status: 200,
                    body: body_for(&request.headers["x-nylon-nonce"]),
                })
            }),
        };
        let client = NylonMetricsClient::with_transport(config, Arc::new(transport)).unwrap();
        assert!(!format!("{client:?}").contains(API_SECRET));

        let error = client.get_metrics().await.unwrap_err();
        assert_eq!(error.reason, SdkErrorReason::Internal, "{name}");
        assert_eq!(
            error.message, "Could not verify the server response",
            "{name}"
        );
    }
}

#[test]
fn v2_hmac_sha512_signing_response_and_webhook_verification() {
    let secret = "nps_v2_pq_secret";
    let sig_v2 = create_signature_v2(
        FINGERPRINT,
        NONCE,
        TIMESTAMP,
        &json!({ "amount": 5000, "currency": "UGX" }),
        secret,
    );
    assert_eq!(sig_v2.len(), 128);

    let data = json!({ "ok": true, "amount": 5000 });
    let resp_sig_v2 = hmac_sha512_hex(
        secret.as_bytes(),
        create_canonical_payload(&data).as_bytes(),
    );
    assert!(verify_response_signature(&data, &resp_sig_v2, secret));
    assert!(!verify_response_signature(
        &data,
        &resp_sig_v2.to_ascii_uppercase(),
        secret
    ));

    let body = json!({
        "delivery_id": "dlv-v2",
        "event": "transaction.successful",
        "timestamp": Utc::now().to_rfc3339(),
    })
    .to_string();
    let wh_sig_v2 = hmac_sha512_hex(WEBHOOK_SECRET.as_bytes(), body.as_bytes());
    assert!(verify_webhook_signature(VerifyWebhookInput {
        payload: body.as_bytes(),
        signature: &wh_sig_v2,
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
    assert!(!verify_webhook_signature(VerifyWebhookInput {
        payload: body.as_bytes(),
        signature: &wh_sig_v2.to_ascii_uppercase(),
        secret: WEBHOOK_SECRET,
        tolerance_seconds: None,
    }));
}
