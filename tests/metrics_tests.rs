//! The metrics client over a mocked transport: what it sends, that it sends it once,
//! and that the numbers arrive as the server wrote them.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nylonpay::{
    create_canonical_payload, create_nylon_metrics, create_signature, hmac_sha256_hex,
    AccountBalance, AverageProcessingTime, HttpRequest, HttpResponse, HttpTransport,
    HttpTransportError, MonthlyLimit, NylonMetricsClient, NylonMetricsConfig, SdkError,
    SdkErrorReason,
};
use serde_json::{json, Value};

const API_KEY: &str = "npk_metrics";
const API_SECRET: &str = "nps_metrics";
const BASE_URL: &str = "https://unit.test/api/services";

type Answer = Result<HttpResponse, HttpTransportError>;
type AnswerFn = Arc<dyn Fn(&HttpRequest) -> Answer + Send + Sync>;

/// Answers every request in the test and keeps what was sent.
struct RecordingTransport {
    answer: AnswerFn,
    sent: Arc<Mutex<Vec<HttpRequest>>>,
}

#[async_trait]
impl HttpTransport for RecordingTransport {
    async fn post(&self, request: HttpRequest) -> Answer {
        let answer = (self.answer)(&request);
        self.sent.lock().unwrap().push(request);
        answer
    }
}

/// A metrics client, the requests it sent and the errors it reported.
struct Harness {
    client: NylonMetricsClient,
    sent: Arc<Mutex<Vec<HttpRequest>>>,
    reported: Arc<Mutex<Vec<SdkError>>>,
}

fn client_answering(answer: impl Fn(&HttpRequest) -> Answer + Send + Sync + 'static) -> Harness {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let reported = Arc::new(Mutex::new(Vec::new()));
    let reported_errors = Arc::clone(&reported);

    let mut config = NylonMetricsConfig::new(API_KEY, API_SECRET);
    config.base_url = Some(BASE_URL.to_string());
    config.on_error = Some(Arc::new(move |error: &SdkError| {
        reported_errors.lock().unwrap().push(error.clone());
    }));

    let transport = RecordingTransport {
        answer: Arc::new(answer),
        sent: Arc::clone(&sent),
    };
    let client = NylonMetricsClient::with_transport(config, Arc::new(transport)).unwrap();
    Harness {
        client,
        sent,
        reported,
    }
}

/// What the server sends, amounts as decimal strings.
fn metrics() -> Value {
    json!({
        "readAt": "2026-12-27T09:30:00.000Z",
        "wallets": [
            {
                "country": "UG",
                "currency": "UGX",
                "balance": "1250000.0001",
                "netCollected": "5400000",
                "netPaidOut": "3100000",
                "netWithdrawn": "1050000",
                "feesPaid": "162000.5",
                "averageProcessingTimeMs": { "all": 14200, "successful": 12100, "failed": 41000 },
                "monthlyLimit": {
                    "limit": "10000000",
                    "used": "4200000",
                    "reached": false,
                    "resetsAt": "2026-12-31T21:00:00.000Z"
                },
                "accounts": [
                    {
                        "id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
                        "name": "Main",
                        "status": "active",
                        "currency": "UGX",
                        "balance": "1250000"
                    },
                    {
                        "id": "16fd2706-8baf-433b-82eb-8c7fada847da",
                        "name": "Shop",
                        "status": "resting",
                        "currency": "UGX",
                        "balance": "0.0001"
                    }
                ]
            },
            {
                "country": "UG",
                "currency": "USD",
                "balance": "18.75",
                "netCollected": "18.75",
                "netPaidOut": "0",
                "netWithdrawn": "0",
                "feesPaid": "0.6",
                "averageProcessingTimeMs": { "all": null, "successful": null, "failed": null },
                "monthlyLimit": null,
                "accounts": []
            }
        ]
    })
}

fn answer(status: u16, body: Value) -> Answer {
    Ok(HttpResponse {
        status,
        body: serde_json::to_vec(&body).unwrap(),
    })
}

/// Answers the way the backend does: the nonce inside the data, all of it signed.
fn signed_answer(request: &HttpRequest, mut data: Value) -> Answer {
    data["_requestNonce"] = json!(request.headers["x-nylon-nonce"]);
    let canonical = create_canonical_payload(&data);
    let signature = hmac_sha256_hex(API_SECRET.as_bytes(), canonical.as_bytes());
    data["_responseSignature"] = json!(signature);
    answer(
        200,
        json!({ "status": true, "message": "OK", "data": data }),
    )
}

#[test]
fn asks_for_the_same_key_pair_as_the_payment_client() {
    let refused = [
        ("", API_SECRET, "apiKey is required"),
        ("bad", API_SECRET, "apiKey must start with \"npk_\""),
        (API_KEY, "", "apiSecret is required"),
        (API_KEY, "bad", "apiSecret must start with \"nps_\""),
    ];
    for (api_key, api_secret, message) in refused {
        let error = create_nylon_metrics(NylonMetricsConfig::new(api_key, api_secret)).unwrap_err();
        assert_eq!(error.reason, SdkErrorReason::Validation);
        assert_eq!(error.message, message);
    }
}

#[tokio::test]
async fn sends_a_signed_request_that_names_nothing_but_the_action() {
    let harness = client_answering(|request| signed_answer(request, metrics()));
    harness.client.get_metrics().await.unwrap();

    let sent = harness.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let request = &sent[0];
    let envelope: Value = serde_json::from_str(&request.body).unwrap();
    let payload = &envelope["payload"];
    let fingerprint = payload["_fingerprint"].as_str().unwrap();
    assert_eq!(request.url, BASE_URL);
    assert_eq!(
        envelope,
        json!({
            "intent": "execute",
            "service": "sdk",
            "action": "sdk-get-metrics",
            "payload": { "_fingerprint": fingerprint }
        })
    );
    assert_eq!(request.headers["x-nylon-key"], API_KEY);
    assert_eq!(
        request.headers["x-nylon-signature"],
        create_signature(
            fingerprint,
            &request.headers["x-nylon-nonce"],
            &request.headers["x-nylon-timestamp"],
            payload,
            API_SECRET
        )
    );
}

#[tokio::test]
async fn returns_the_numbers_exactly_as_the_server_sent_them() {
    let harness = client_answering(|request| signed_answer(request, metrics()));
    let result = harness.client.get_metrics().await.unwrap();

    assert_eq!(result.read_at, "2026-12-27T09:30:00.000Z");
    assert_eq!(result.wallets.len(), 2);
    let ugx = &result.wallets[0];
    assert_eq!(ugx.balance, "1250000.0001");
    assert_eq!(ugx.net_collected, "5400000");
    assert_eq!(ugx.net_paid_out, "3100000");
    assert_eq!(ugx.net_withdrawn, "1050000");
    assert_eq!(ugx.fees_paid, "162000.5");
    assert_eq!(
        ugx.average_processing_time_ms,
        AverageProcessingTime {
            all: Some(14_200),
            successful: Some(12_100),
            failed: Some(41_000),
        }
    );
    assert_eq!(
        ugx.monthly_limit,
        Some(MonthlyLimit {
            limit: "10000000".into(),
            used: "4200000".into(),
            reached: false,
            resets_at: "2026-12-31T21:00:00.000Z".into(),
        })
    );
    assert_eq!(
        ugx.accounts[1],
        AccountBalance {
            id: "16fd2706-8baf-433b-82eb-8c7fada847da".into(),
            name: "Shop".into(),
            status: "resting".into(),
            currency: "UGX".into(),
            balance: "0.0001".into(),
        }
    );

    let usd = &result.wallets[1];
    assert_eq!(usd.balance, "18.75");
    assert_eq!(usd.average_processing_time_ms.all, None);
    assert_eq!(usd.monthly_limit, None);
    assert!(usd.accounts.is_empty());

    // Nothing the server sent was dropped or rewritten on the way.
    assert_eq!(serde_json::to_value(&result).unwrap(), metrics());
}

#[tokio::test]
async fn a_signed_answer_without_an_amount_is_refused_never_read_as_zero() {
    let harness = client_answering(|request| {
        signed_answer(
            request,
            json!({
                "readAt": "2026-12-27T09:30:00.000Z",
                "wallets": [{ "country": "UG", "currency": "UGX" }]
            }),
        )
    });

    let error = harness.client.get_metrics().await.unwrap_err();
    assert_eq!(error.reason, SdkErrorReason::Internal);
    assert_eq!(
        error.message,
        "Received an invalid response from the server"
    );
    assert_eq!(*harness.reported.lock().unwrap(), vec![error]);
}

#[tokio::test]
async fn sends_one_request_whatever_goes_wrong() {
    let failures = [
        (
            SdkErrorReason::Internal,
            answer(
                500,
                json!({ "status": false, "message": "Something went wrong" }),
            ),
        ),
        (
            SdkErrorReason::ServicesDown,
            Err(HttpTransportError::Network("connection reset".into())),
        ),
        (SdkErrorReason::Timeout, Err(HttpTransportError::Timeout)),
    ];
    for (reason, failure) in failures {
        let harness = client_answering(move |_| failure.clone());
        let error = harness.client.get_metrics().await.unwrap_err();
        assert_eq!(error.reason, reason);
        assert_eq!(harness.sent.lock().unwrap().len(), 1, "{reason}");
    }
}

#[tokio::test]
async fn hands_a_rate_limit_answer_to_on_error_once_and_returns_it() {
    let message = "Metrics can be read once every 5 minutes. Try again in about 3 minutes.";
    let harness = client_answering(move |_| {
        answer(
            400,
            json!({
                "status": false,
                "message": format!("{message} -- error-type: rate_limit"),
                "data": {}
            }),
        )
    });

    let error = harness.client.get_metrics().await.unwrap_err();
    assert_eq!(error.reason, SdkErrorReason::RateLimit);
    assert_eq!(error.message, message);
    assert_eq!(*harness.reported.lock().unwrap(), vec![error]);
    assert_eq!(harness.sent.lock().unwrap().len(), 1);
}
