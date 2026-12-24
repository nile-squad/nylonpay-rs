//! HTTP transport layer: Nile.js envelope, fresh per-retry signing, streaming
//! response size bounds, fail-closed response signature + nonce verification,
//! reachability gating, and global `on_error` reporting.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use rand::Rng;
use serde_json::{json, Map, Value};

use crate::crypto::{
    constant_time_eq, create_signature, create_timestamp, fingerprint, generate_nonce,
    verify_response_signature,
};
use crate::errors::{parse_error_tail, SdkError, SdkErrorReason};
use crate::reachability::{PreSendDecision, ReachabilityTracker, REACHABILITY_PROBE_TIMEOUT};
use crate::types::{NylonPayConfig, SdkErrorHandler, UNREACHABLE_NYLON_DOWN};

/// Low-level HTTP request passed to [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Target URL.
    pub url: String,
    /// HTTP headers.
    pub headers: HashMap<String, String>,
    /// UTF-8 JSON request body.
    pub body: String,
    /// Per-attempt timeout.
    pub timeout: Duration,
    /// Maximum allowed response bytes (enforced while streaming).
    pub max_response_bytes: usize,
}

/// Low-level HTTP response returned by [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Low-level transport error returned by [`HttpTransport`].
#[derive(Debug, Clone)]
pub enum HttpTransportError {
    /// Request timed out.
    Timeout,
    /// Response body exceeded `max_response_bytes` while reading.
    BodyTooLarge,
    /// Network or connection error.
    Network(String),
}

/// Pluggable HTTP transport abstraction (default: [`ReqwestTransport`]).
#[async_trait]
pub trait HttpTransport: Send + Sync {
    /// Execute a POST request, enforcing `request.max_response_bytes` while streaming.
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError>;
}

/// Production HTTP transport backed by `reqwest` with streaming size enforcement.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Construct a new `reqwest`-backed transport.
    pub fn new() -> Result<Self, SdkError> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, HttpTransportError> {
        let mut builder = self
            .client
            .post(&request.url)
            .timeout(request.timeout)
            .body(request.body);

        for (k, v) in &request.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }

        let response = builder.send().await.map_err(|err| {
            if err.is_timeout() {
                HttpTransportError::Timeout
            } else {
                HttpTransportError::Network(err.to_string())
            }
        })?;

        let status = response.status().as_u16();

        // Check declared Content-Length first to reject immediately before buffering.
        if let Some(len) = response.content_length() {
            if len as usize > request.max_response_bytes {
                return Err(HttpTransportError::BodyTooLarge);
            }
        }

        // Stream chunks and abort as soon as the running byte count exceeds the cap (Spec S17).
        let mut stream = response.bytes_stream();
        let mut collected = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| {
                if err.is_timeout() {
                    HttpTransportError::Timeout
                } else {
                    HttpTransportError::Network(err.to_string())
                }
            })?;
            if collected.len().saturating_add(chunk.len()) > request.max_response_bytes {
                return Err(HttpTransportError::BodyTooLarge);
            }
            collected.extend_from_slice(&chunk);
        }

        Ok(HttpResponse {
            status,
            body: collected,
        })
    }
}

const RETRYABLE_STATUS_CODES: &[u16] = &[408, 429, 500, 502, 503, 504];

pub(crate) struct Transport {
    api_key: String,
    api_secret: String,
    base_url: String,
    timeout: Duration,
    max_retries: u32,
    max_response_bytes: usize,
    http: Arc<dyn HttpTransport>,
    reachability: ReachabilityTracker,
    on_error: Option<SdkErrorHandler>,
    backoff_enabled: bool,
}

impl Transport {
    pub(crate) fn new(
        config: &NylonPayConfig,
        http: Arc<dyn HttpTransport>,
        reachability: ReachabilityTracker,
        backoff_enabled: bool,
    ) -> Self {
        Self {
            api_key: config.api_key.clone(),
            api_secret: config.api_secret.clone(),
            base_url: config.resolved_base_url().to_string(),
            timeout: config.resolved_timeout(),
            max_retries: config.resolved_max_retries(),
            max_response_bytes: config.resolved_max_response_bytes(),
            http,
            reachability,
            on_error: config.on_error.clone(),
            backoff_enabled,
        }
    }

    pub(crate) fn report_error(&self, error: &SdkError) {
        if let Some(handler) = &self.on_error {
            let _ = catch_unwind(AssertUnwindSafe(|| handler(error)));
        }
    }

    async fn run_reachability_probe(&self) -> Result<(), SdkError> {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());

        let req = HttpRequest {
            url: self.base_url.clone(),
            headers,
            body: "{}".to_string(),
            timeout: REACHABILITY_PROBE_TIMEOUT,
            max_response_bytes: self.max_response_bytes,
        };

        match self.http.post(req).await {
            Ok(resp) => {
                if let Some(err) = ReachabilityTracker::classify_http_status(resp.status) {
                    self.reachability.note_down(err.clone());
                    Err(err)
                } else {
                    self.reachability.note_up();
                    Ok(())
                }
            }
            Err(HttpTransportError::Timeout) => {
                let err = SdkError::new(SdkErrorReason::ServicesDown, UNREACHABLE_NYLON_DOWN, true)
                    .with_code("unreachable");
                self.reachability.note_down(err.clone());
                Err(err)
            }
            Err(HttpTransportError::Network(msg)) => {
                let err = ReachabilityTracker::classify_error_message(&msg);
                self.reachability.note_down(err.clone());
                Err(err)
            }
            Err(HttpTransportError::BodyTooLarge) => {
                self.reachability.note_up();
                Ok(())
            }
        }
    }

    pub(crate) async fn execute(
        &self,
        action: &str,
        mut payload: Value,
    ) -> Result<Value, SdkError> {
        match self.reachability.decide_before_send() {
            PreSendDecision::SendSigned => {}
            PreSendDecision::Blocked(err) => {
                self.report_error(&err);
                return Err(err);
            }
            PreSendDecision::RunProbe => {
                if let Err(err) = self.run_reachability_probe().await {
                    self.report_error(&err);
                    return Err(err);
                }
            }
        }

        let fp = fingerprint().to_string();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("_fingerprint".to_string(), Value::String(fp.clone()));
        } else {
            let mut obj = Map::new();
            obj.insert("_fingerprint".to_string(), Value::String(fp.clone()));
            payload = Value::Object(obj);
        }

        let envelope = json!({
            "intent": "execute",
            "service": "sdk",
            "action": action,
            "payload": payload,
        });
        let body_string = serde_json::to_string(&envelope)
            .map_err(|e| SdkError::new(SdkErrorReason::Internal, e.to_string(), false))?;
        let signed_payload = envelope.get("payload").cloned().unwrap_or(Value::Null);

        let mut attempt: u32 = 0;

        loop {
            // Sign fresh on every attempt (Spec D19): new nonce, timestamp, and signature.
            let nonce = generate_nonce();
            let timestamp = create_timestamp();
            let signature =
                create_signature(&fp, &nonce, &timestamp, &signed_payload, &self.api_secret);

            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            headers.insert("x-nylon-key".to_string(), self.api_key.clone());
            headers.insert("x-nylon-nonce".to_string(), nonce.clone());
            headers.insert("x-nylon-timestamp".to_string(), timestamp);
            headers.insert("x-nylon-signature".to_string(), signature);
            headers.insert("x-nylon-features".to_string(), "error-code".to_string());

            let req = HttpRequest {
                url: self.base_url.clone(),
                headers,
                body: body_string.clone(),
                timeout: self.timeout,
                max_response_bytes: self.max_response_bytes,
            };

            let resp = match self.http.post(req).await {
                Ok(r) => r,
                Err(HttpTransportError::BodyTooLarge) => {
                    let err = SdkError::new(
                        SdkErrorReason::Internal,
                        "Received an invalid response from the server",
                        false,
                    );
                    self.report_error(&err);
                    return Err(err);
                }
                Err(HttpTransportError::Timeout) => {
                    if attempt < self.max_retries {
                        self.sleep_backoff(attempt).await;
                        attempt += 1;
                        continue;
                    }
                    self.reachability.note_down(
                        SdkError::new(SdkErrorReason::ServicesDown, UNREACHABLE_NYLON_DOWN, true)
                            .with_code("unreachable"),
                    );
                    let err = SdkError::new(SdkErrorReason::Timeout, "The request timed out", true);
                    self.report_error(&err);
                    return Err(err);
                }
                Err(HttpTransportError::Network(msg)) => {
                    if attempt < self.max_retries {
                        self.sleep_backoff(attempt).await;
                        attempt += 1;
                        continue;
                    }
                    let err = ReachabilityTracker::classify_error_message(&msg);
                    self.reachability.note_down(err.clone());
                    self.report_error(&err);
                    return Err(err);
                }
            };

            if !matches!(resp.status, 502..=504) {
                self.reachability.note_up();
            }

            if RETRYABLE_STATUS_CODES.contains(&resp.status) && attempt < self.max_retries {
                self.sleep_backoff(attempt).await;
                attempt += 1;
                continue;
            }

            match self.parse_and_verify(&resp, &nonce) {
                Ok(data) => return Ok(data),
                Err(err) => {
                    if matches!(resp.status, 502..=504) {
                        self.reachability.note_down(err.clone());
                    }
                    self.report_error(&err);
                    return Err(err);
                }
            }
        }
    }

    fn parse_and_verify(&self, resp: &HttpResponse, sent_nonce: &str) -> Result<Value, SdkError> {
        if let Some(gateway_err) = ReachabilityTracker::classify_http_status(resp.status) {
            return Err(gateway_err);
        }

        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            )
        })?;

        let Some(root) = parsed.as_object() else {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            ));
        };

        let Some(status_val) = root.get("status").and_then(Value::as_bool) else {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            ));
        };

        if !status_val {
            let raw_msg = root
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Nylon Pay request failed");
            let (clean, reason, code) = parse_error_tail(raw_msg, Some(resp.status));
            let mut err =
                SdkError::new(reason, clean, RETRYABLE_STATUS_CODES.contains(&resp.status));
            if let Some(c) = code {
                err = err.with_code(c);
            }
            return Err(err);
        }

        let Some(data_obj) = root.get("data").and_then(Value::as_object) else {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            ));
        };

        // Fail closed: _responseSignature MUST be present and valid (Spec D15, S10, S11).
        let Some(response_sig) = data_obj.get("_responseSignature").and_then(Value::as_str) else {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Could not verify the server response",
                false,
            ));
        };

        let mut stripped = data_obj.clone();
        stripped.remove("_responseSignature");

        if !verify_response_signature(
            &Value::Object(stripped.clone()),
            response_sig,
            &self.api_secret,
        ) {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Could not verify the server response",
                false,
            ));
        }

        // Bind response to this specific request via echoed _requestNonce (Spec D21, S15).
        let Some(echoed_nonce) = stripped.get("_requestNonce").and_then(Value::as_str) else {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Could not verify the server response",
                false,
            ));
        };

        if !constant_time_eq(echoed_nonce, sent_nonce) {
            return Err(SdkError::new(
                SdkErrorReason::Internal,
                "Could not verify the server response",
                false,
            ));
        }

        stripped.remove("_requestNonce");
        Ok(Value::Object(stripped))
    }

    async fn sleep_backoff(&self, attempt: u32) {
        if !self.backoff_enabled {
            return;
        }
        let base_ms = 1000u64.saturating_mul(1u64 << attempt.min(4));
        let jitter_ms = rand::thread_rng().gen_range(0..500);
        tokio::time::sleep(Duration::from_millis(base_ms + jitter_ms)).await;
    }
}
