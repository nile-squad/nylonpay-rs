//! Per-client reachability tracker (Spec Configuration §Offline and Nylon down, D22).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;

use crate::errors::{SdkError, SdkErrorReason};
use crate::types::{UNREACHABLE_HOST_OFFLINE, UNREACHABLE_NYLON_DOWN};

/// Duration a recent successful round-trip stays fresh (5 minutes).
pub const REACHABILITY_SUCCESS_FRESH: Duration = Duration::from_secs(5 * 60);

/// Minimum pause between reachability probes while Nylon Pay is down (15 seconds).
pub const REACHABILITY_DOWN_RECHECK: Duration = Duration::from_secs(15);

/// Timeout for the unsigned `{}` reachability probe (3 seconds).
pub const REACHABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Clock provider for deterministic tests.
pub(crate) type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Default)]
struct ReachabilityState {
    known_down: bool,
    last_down_error: Option<SdkError>,
    last_success_ms: Option<i64>,
    last_check_ms: Option<i64>,
}

/// Thread-safe reachability state machine shared by one client's transport.
pub(crate) struct ReachabilityTracker {
    state: Mutex<ReachabilityState>,
    now_ms: ClockFn,
    fresh_window_ms: i64,
    recheck_pause_ms: i64,
}

pub(crate) enum PreSendDecision {
    SendSigned,
    RunProbe,
    Blocked(SdkError),
}

impl ReachabilityTracker {
    pub(crate) fn new() -> Self {
        Self::with_clock(
            Arc::new(|| Utc::now().timestamp_millis()),
            REACHABILITY_SUCCESS_FRESH,
            REACHABILITY_DOWN_RECHECK,
        )
    }

    pub(crate) fn with_clock(
        now_ms: ClockFn,
        fresh_window: Duration,
        recheck_pause: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(ReachabilityState::default()),
            now_ms,
            fresh_window_ms: fresh_window.as_millis() as i64,
            recheck_pause_ms: recheck_pause.as_millis() as i64,
        }
    }

    pub(crate) fn decide_before_send(&self) -> PreSendDecision {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = (self.now_ms)();

        if !guard.known_down {
            // Fresh success (< 5 min) skips probe; cold start or stale success
            // lets the signed call itself act as the check (Spec D22).
            let _is_fresh = guard
                .last_success_ms
                .is_some_and(|ts| now.saturating_sub(ts) < self.fresh_window_ms);
            return PreSendDecision::SendSigned;
        }

        if let Some(last_check) = guard.last_check_ms {
            let elapsed = now.saturating_sub(last_check);
            if elapsed < self.recheck_pause_ms && elapsed < self.fresh_window_ms {
                let err = guard.last_down_error.clone().unwrap_or_else(|| {
                    SdkError::new(SdkErrorReason::ServicesDown, UNREACHABLE_NYLON_DOWN, true)
                        .with_code("unreachable")
                });
                return PreSendDecision::Blocked(err);
            }
        }

        PreSendDecision::RunProbe
    }

    pub(crate) fn note_up(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = (self.now_ms)();
        guard.known_down = false;
        guard.last_down_error = None;
        guard.last_success_ms = Some(now);
        guard.last_check_ms = Some(now);
    }

    pub(crate) fn note_down(&self, error: SdkError) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = (self.now_ms)();
        guard.known_down = true;
        guard.last_down_error = Some(error);
        guard.last_check_ms = Some(now);
    }

    /// Classify HTTP status for gateway-down detection (502/503/504 -> SERVICES_DOWN).
    pub(crate) fn classify_http_status(status: u16) -> Option<SdkError> {
        if matches!(status, 502..=504) {
            Some(
                SdkError::new(SdkErrorReason::ServicesDown, UNREACHABLE_NYLON_DOWN, true)
                    .with_code("unreachable"),
            )
        } else {
            None
        }
    }

    /// Classify a transport error message as `NETWORK` (offline/DNS) vs `SERVICES_DOWN`.
    pub(crate) fn classify_error_message(message: &str) -> SdkError {
        let lower = message.to_ascii_lowercase();
        let is_offline = lower.contains("dns error")
            || lower.contains("failed to lookup address")
            || lower.contains("no such host")
            || lower.contains("name or service not known")
            || lower.contains("temporary failure in name resolution")
            || lower.contains("nodename nor servname")
            || lower.contains("network is unreachable")
            || lower.contains("no route to host");

        if is_offline {
            SdkError::new(SdkErrorReason::Network, UNREACHABLE_HOST_OFFLINE, true)
                .with_code("unreachable")
        } else {
            SdkError::new(SdkErrorReason::ServicesDown, UNREACHABLE_NYLON_DOWN, true)
                .with_code("unreachable")
        }
    }
}
