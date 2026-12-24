//! Event-driven `PaymentInstance` returned by async collection and payout operations.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::Rng;
use tokio::sync::watch;

use crate::errors::{SdkError, SdkErrorReason};
use crate::types::{BoxFuture, EventData, OnDelayed, PaymentEvent, StatusResponse, Transaction};

/// Opaque handle returned when registering a listener, used with [`PaymentInstance::off`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListenerId(u64);

type EventCallback = Arc<dyn Fn(&EventData) + Send + Sync>;

struct ListenerEntry {
    id: ListenerId,
    once: bool,
    callback: EventCallback,
}

struct SharedState {
    status: String,
    processing_emitted: bool,
    terminated: bool,
    listeners: HashMap<PaymentEvent, Vec<ListenerEntry>>,
    final_result: Option<Option<Transaction>>,
}

pub(crate) type StatusFetcher =
    Arc<dyn Fn(String) -> BoxFuture<'static, Result<StatusResponse, SdkError>> + Send + Sync>;

pub(crate) type TransactionFetcher =
    Arc<dyn Fn(String) -> BoxFuture<'static, Result<Transaction, SdkError>> + Send + Sync>;

/// Event-driven handle for an in-flight collection or payout.
///
/// Register listeners with [`PaymentInstance::on`] or [`PaymentInstance::once`]
/// and block until completion with [`PaymentInstance::wait`].
#[derive(Clone)]
pub struct PaymentInstance {
    reference: Arc<String>,
    shared: Arc<Mutex<SharedState>>,
    done_rx: watch::Receiver<bool>,
    next_listener_id: Arc<AtomicU64>,
}

pub(crate) struct PaymentInstanceParams {
    pub reference: String,
    pub initial_status: String,
    pub initial_transaction: Option<Transaction>,
    pub initial_error: Option<SdkError>,
    pub get_status: StatusFetcher,
    pub get_transaction: TransactionFetcher,
    pub base_poll_interval: Duration,
    pub max_poll_duration: Option<Duration>,
    pub max_poll_attempts: Option<u32>,
    pub on_delayed: OnDelayed,
    pub start_delay: Duration,
}

impl PaymentInstance {
    pub(crate) fn spawn(params: PaymentInstanceParams) -> Self {
        let reference = Arc::new(params.reference);
        let shared = Arc::new(Mutex::new(SharedState {
            status: params.initial_status,
            processing_emitted: false,
            terminated: false,
            listeners: HashMap::new(),
            final_result: None,
        }));
        let (done_tx, done_rx) = watch::channel(false);

        let instance = Self {
            reference: Arc::clone(&reference),
            shared: Arc::clone(&shared),
            done_rx,
            next_listener_id: Arc::new(AtomicU64::new(1)),
        };

        let ref_clone = Arc::clone(&reference);
        let shared_clone = Arc::clone(&shared);
        tokio::spawn(async move {
            run_lifecycle(
                ref_clone,
                shared_clone,
                done_tx,
                params.initial_transaction,
                params.initial_error,
                params.get_status,
                params.get_transaction,
                params.base_poll_interval,
                params.max_poll_duration,
                params.max_poll_attempts,
                params.on_delayed,
                params.start_delay,
            )
            .await;
        });

        instance
    }

    /// Immutable transaction reference.
    pub fn reference(&self) -> &str {
        self.reference.as_str()
    }

    /// Latest known transaction status.
    pub fn status(&self) -> String {
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    /// Register a listener for `event`. Returns the [`ListenerId`] for removal via [`Self::off`].
    pub fn on<F>(&self, event: PaymentEvent, handler: F) -> ListenerId
    where
        F: Fn(&EventData) + Send + Sync + 'static,
    {
        self.register(event, false, Arc::new(handler))
    }

    /// Register a listener that fires at most once.
    pub fn once<F>(&self, event: PaymentEvent, handler: F) -> ListenerId
    where
        F: Fn(&EventData) + Send + Sync + 'static,
    {
        self.register(event, true, Arc::new(handler))
    }

    /// Remove a previously registered listener. No-op if not found.
    pub fn off(&self, event: PaymentEvent, id: ListenerId) -> &Self {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = guard.listeners.get_mut(&event) {
            entries.retain(|entry| entry.id != id);
        }
        self
    }

    /// Wait until the transaction reaches a terminal state (or returns early when
    /// delayed and `on_delayed == OnDelayed::Return`).
    ///
    /// Resolves to `Some(Transaction)` on success (or delayed early return), and
    /// `None` on failure, cancellation, timeout, or polling error. Never panics.
    pub async fn wait(&self) -> Option<Transaction> {
        let mut rx = self.done_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .final_result
            .clone()
            .flatten()
    }

    fn register(&self, event: PaymentEvent, once: bool, callback: EventCallback) -> ListenerId {
        let id = ListenerId(self.next_listener_id.fetch_add(1, Ordering::Relaxed));
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .listeners
            .entry(event)
            .or_default()
            .push(ListenerEntry { id, once, callback });
        id
    }
}

pub(crate) fn is_terminal_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "successful" | "failed" | "cancelled" | "completed"
    )
}

/// Compute poll interval with two-minute exponential doubling capped at 15 seconds.
pub fn compute_poll_interval(elapsed: Duration, base: Duration) -> Duration {
    let two_minutes = Duration::from_secs(120);
    if elapsed < two_minutes {
        return base;
    }
    let periods = ((elapsed.as_millis() - two_minutes.as_millis()) / two_minutes.as_millis()) + 1;
    let shift = periods.min(30) as u32;
    let scaled_ms = (base.as_millis() as u64).saturating_mul(1u64 << shift);
    Duration::from_millis(scaled_ms.min(15_000))
}

#[allow(clippy::too_many_arguments)]
async fn run_lifecycle(
    reference: Arc<String>,
    shared: Arc<Mutex<SharedState>>,
    done_tx: watch::Sender<bool>,
    initial_transaction: Option<Transaction>,
    initial_error: Option<SdkError>,
    get_status: StatusFetcher,
    get_transaction: TransactionFetcher,
    base_poll_interval: Duration,
    max_poll_duration: Option<Duration>,
    max_poll_attempts: Option<u32>,
    on_delayed: OnDelayed,
    start_delay: Duration,
) {
    // Next-tick yield so listeners attached immediately after collect_payment/make_payout fire.
    if !start_delay.is_zero() {
        tokio::time::sleep(start_delay).await;
    } else {
        tokio::task::yield_now().await;
    }

    if let Some(err) = initial_error {
        emit_terminal_error(&reference, &shared, &done_tx, err);
        return;
    }

    if let Some(tx) = initial_transaction {
        if is_terminal_status(&tx.status) {
            emit_processing_once(&reference, &shared);
            emit_terminal_transaction(&reference, &shared, &done_tx, tx);
            return;
        }
    }

    emit_processing_once(&reference, &shared);

    let start = Instant::now();
    let mut attempts: u32 = 0;

    loop {
        if let Some(max_attempts) = max_poll_attempts {
            if attempts >= max_attempts {
                emit_terminal_error(
                    &reference,
                    &shared,
                    &done_tx,
                    SdkError::new(
                        SdkErrorReason::Timeout,
                        "Timed out waiting for the transaction status to update",
                        true,
                    ),
                );
                return;
            }
        }
        if let Some(max_duration) = max_poll_duration {
            if start.elapsed() >= max_duration {
                emit_terminal_error(
                    &reference,
                    &shared,
                    &done_tx,
                    SdkError::new(
                        SdkErrorReason::Timeout,
                        "Timed out waiting for the transaction status to update",
                        true,
                    ),
                );
                return;
            }
        }

        attempts += 1;
        let status_resp = match (get_status)(reference.as_str().to_string()).await {
            Ok(resp) => resp,
            Err(err) => {
                // First poll NOT_FOUND is expected during backend propagation.
                if attempts == 1 && err.reason == SdkErrorReason::NotFound {
                    sleep_next_poll(start, base_poll_interval).await;
                    continue;
                }
                emit_terminal_error(&reference, &shared, &done_tx, err);
                return;
            }
        };

        if !status_resp.reference.is_empty() && status_resp.reference != *reference {
            emit_terminal_error(
                &reference,
                &shared,
                &done_tx,
                SdkError::new(
                    SdkErrorReason::Internal,
                    "Received an unexpected transaction reference from the server",
                    false,
                ),
            );
            return;
        }

        {
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            guard.status = status_resp.status.clone();
        }

        if is_terminal_status(&status_resp.status) {
            let full_tx = match (get_transaction)(reference.as_str().to_string()).await {
                Ok(tx) => tx,
                Err(_) => transaction_from_status(&status_resp, &reference),
            };
            emit_processing_once(&reference, &shared);
            emit_terminal_transaction(&reference, &shared, &done_tx, full_tx);
            return;
        }

        if status_resp.delayed == Some(true) && on_delayed == OnDelayed::Return {
            let pending_tx = transaction_from_status(&status_resp, &reference);
            {
                let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                if guard.terminated {
                    return;
                }
                guard.terminated = true;
                guard.final_result = Some(Some(pending_tx));
            }
            let _ = done_tx.send(true);
            return;
        }

        sleep_next_poll(start, base_poll_interval).await;
    }
}

async fn sleep_next_poll(start: Instant, base_interval: Duration) {
    let interval = compute_poll_interval(start.elapsed(), base_interval);
    let jitter_ms = if base_interval >= Duration::from_millis(100) {
        rand::thread_rng().gen_range(0..250)
    } else {
        0
    };
    tokio::time::sleep(interval + Duration::from_millis(jitter_ms)).await;
}

fn transaction_from_status(status: &StatusResponse, fallback_ref: &str) -> Transaction {
    Transaction {
        id: status.id.clone(),
        reference: if status.reference.is_empty() {
            fallback_ref.to_string()
        } else {
            status.reference.clone()
        },
        amount: status.amount,
        currency: status.currency.clone(),
        status: status.status.clone(),
        operator_tid: status.operator_tid.clone(),
        failure_reason: status.failure_reason.clone(),
        failure_category: status.failure_category.clone(),
        failure_code: status.failure_code.clone(),
        status_text: status.status_text.clone(),
        updated_at: status.updated_at.clone(),
        delayed: status.delayed,
        ..Transaction::default()
    }
}

fn emit_processing_once(reference: &str, shared: &Mutex<SharedState>) {
    let should_emit = {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        if guard.processing_emitted || guard.terminated {
            false
        } else {
            guard.processing_emitted = true;
            true
        }
    };
    if should_emit {
        emit(
            shared,
            EventData {
                event: PaymentEvent::Processing,
                reference: reference.to_string(),
                transaction: None,
                error: None,
                reason: None,
                code: None,
                retryable: None,
                timestamp: Utc::now().to_rfc3339(),
            },
        );
    }
}

fn emit_terminal_transaction(
    reference: &str,
    shared: &Mutex<SharedState>,
    done_tx: &watch::Sender<bool>,
    transaction: Transaction,
) {
    let event = match transaction.status.to_ascii_lowercase().as_str() {
        "successful" | "completed" => PaymentEvent::Success,
        "cancelled" => PaymentEvent::Cancelled,
        _ => PaymentEvent::Failed,
    };

    let should_emit = {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        if guard.terminated {
            false
        } else {
            guard.terminated = true;
            guard.status = transaction.status.clone();
            guard.final_result = Some(if event == PaymentEvent::Success {
                Some(transaction.clone())
            } else {
                None
            });
            true
        }
    };

    if should_emit {
        emit(
            shared,
            EventData {
                event,
                reference: reference.to_string(),
                error: if event == PaymentEvent::Failed {
                    transaction.failure_reason.clone()
                } else {
                    None
                },
                transaction: Some(transaction),
                reason: None,
                code: None,
                retryable: None,
                timestamp: Utc::now().to_rfc3339(),
            },
        );
        let _ = done_tx.send(true);
    }
}

fn emit_terminal_error(
    reference: &str,
    shared: &Mutex<SharedState>,
    done_tx: &watch::Sender<bool>,
    err: SdkError,
) {
    let should_emit = {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        if guard.terminated {
            false
        } else {
            guard.terminated = true;
            guard.final_result = Some(None);
            true
        }
    };

    if should_emit {
        emit(
            shared,
            EventData {
                event: PaymentEvent::Error,
                reference: reference.to_string(),
                transaction: None,
                error: Some(err.message),
                reason: Some(err.reason),
                code: err.code,
                retryable: Some(err.retryable),
                timestamp: Utc::now().to_rfc3339(),
            },
        );
        let _ = done_tx.send(true);
    }
}

fn emit(shared: &Mutex<SharedState>, data: EventData) {
    let callbacks: Vec<EventCallback> = {
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.listeners.get_mut(&data.event) else {
            return;
        };
        let mut out = Vec::with_capacity(entries.len());
        entries.retain(|entry| {
            out.push(Arc::clone(&entry.callback));
            !entry.once
        });
        out
    };

    for cb in callbacks {
        let _ = catch_unwind(AssertUnwindSafe(|| cb(&data)));
    }
}
