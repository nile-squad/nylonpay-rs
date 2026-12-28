//! Read-only metrics client: balances and totals for a metrics key.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::validate_config;
use crate::errors::{SdkError, SdkErrorReason};
use crate::reachability::ReachabilityTracker;
use crate::transport::{HttpTransport, ReqwestTransport, Transport};
use crate::types::{NylonPayConfig, SdkErrorHandler};

/// The server answers one metrics request every 5 minutes for each business, so a
/// repeat is refused and would hide the first error behind a `RATE_LIMIT`.
const METRICS_RETRIES: u32 = 0;

/// Configuration passed to [`create_nylon_metrics`].
#[derive(Clone)]
pub struct NylonMetricsConfig {
    /// A metrics key starting with `npk_`. The server refuses every other kind of key.
    pub api_key: String,
    /// The secret of that key, starting with `nps_`.
    pub api_secret: String,
    /// Complete API endpoint URL. Defaults to [`crate::DEFAULT_BASE_URL`].
    pub base_url: Option<String>,
    /// HTTP timeout. Defaults to 90 seconds.
    pub timeout: Option<Duration>,
    /// Called with the error [`NylonMetricsClient::get_metrics`] returns.
    pub on_error: Option<SdkErrorHandler>,
}

impl NylonMetricsConfig {
    /// Create a configuration with required credentials and spec defaults.
    pub fn new(api_key: impl Into<String>, api_secret: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            api_secret: api_secret.into(),
            base_url: None,
            timeout: None,
            on_error: None,
        }
    }

    fn into_transport_config(self) -> NylonPayConfig {
        NylonPayConfig {
            base_url: self.base_url,
            timeout: self.timeout,
            on_error: self.on_error,
            max_retries: Some(METRICS_RETRIES),
            ..NylonPayConfig::new(self.api_key, self.api_secret)
        }
    }
}

impl fmt::Debug for NylonMetricsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NylonMetricsConfig")
            .field("api_key", &self.api_key)
            .field("api_secret", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Every wallet in the business the metrics key belongs to.
///
/// Amounts are decimal strings in the wallet's own currency, because a balance can
/// carry decimals that an `f64` would lose. Read them with a decimal type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerchantMetrics {
    /// When Nylon Pay read these numbers. ISO 8601.
    pub read_at: String,
    /// The wallets.
    pub wallets: Vec<WalletMetrics>,
}

/// One wallet: its balance, its totals and the accounts under it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletMetrics {
    /// ISO 3166 two-letter code of the wallet's country.
    pub country: String,
    /// The wallet's currency.
    pub currency: String,
    /// The wallet's balance as the dashboard shows it.
    pub balance: String,
    /// What came in, less the fees the merchant paid on it.
    pub net_collected: String,
    /// What went out in payouts, with their fees.
    pub net_paid_out: String,
    /// What was withdrawn, with its fees.
    pub net_withdrawn: String,
    /// Every Nylon Pay fee on the wallet.
    pub fees_paid: String,
    /// How long payments took to finish.
    pub average_processing_time_ms: AverageProcessingTime,
    /// `None` on a wallet that carries no monthly limit.
    pub monthly_limit: Option<MonthlyLimit>,
    /// The accounts under the wallet.
    pub accounts: Vec<AccountBalance>,
}

/// How long payments took to finish, in whole milliseconds. A part is `None` while
/// no payment has finished that way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AverageProcessingTime {
    /// Every finished payment.
    pub all: Option<u64>,
    /// Payments that succeeded.
    pub successful: Option<u64>,
    /// Payments that failed.
    pub failed: Option<u64>,
}

/// How much of a wallet's monthly limit is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonthlyLimit {
    /// The limit for one month.
    pub limit: String,
    /// Counted toward the limit so far this month.
    pub used: String,
    /// True once the limit is used up.
    pub reached: bool,
    /// When the count starts again. ISO 8601.
    pub resets_at: String,
}

/// One account under a wallet, with its balance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBalance {
    /// Account id.
    pub id: String,
    /// Account name.
    pub name: String,
    /// `"active"` or `"suspended"` today. Treat any other value as not active.
    pub status: String,
    /// The wallet's currency.
    pub currency: String,
    /// The account's balance.
    pub balance: String,
}

/// Create a read-only client for a metrics key. Every call returns a new one.
///
/// Make the key under API Settings on your dashboard, with the type
/// "Metrics (read only)".
pub fn create_nylon_metrics(config: NylonMetricsConfig) -> Result<NylonMetricsClient, SdkError> {
    NylonMetricsClient::with_transport(config, Arc::new(ReqwestTransport::new()?))
}

/// Read-only client for balances and totals.
///
/// It is separate from [`crate::NylonPayClient`] because a metrics key reads and does
/// nothing else: the code that holds one gets no payment operation to call.
pub struct NylonMetricsClient {
    base_url: String,
    transport: Transport,
}

impl fmt::Debug for NylonMetricsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NylonMetricsClient")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl NylonMetricsClient {
    /// Construct a client with a custom [`HttpTransport`] (useful for unit tests
    /// and custom HTTP stacks).
    pub fn with_transport(
        config: NylonMetricsConfig,
        http: Arc<dyn HttpTransport>,
    ) -> Result<Self, SdkError> {
        let config = config.into_transport_config();
        validate_config(&config)?;
        Ok(Self {
            base_url: config.resolved_base_url().to_string(),
            transport: Transport::new(&config, http, ReachabilityTracker::new(), false),
        })
    }

    /// Read every wallet in the business: balances, totals and accounts.
    ///
    /// Nylon Pay answers once every 5 minutes for each business. A call inside that
    /// time returns an error with [`SdkErrorReason::RateLimit`], and its message says
    /// how long to wait. Each call sends one signed request.
    pub async fn get_metrics(&self) -> Result<MerchantMetrics, SdkError> {
        let data = self.transport.execute("sdk-get-metrics", json!({})).await?;
        serde_json::from_value(data).map_err(|_| {
            let error = SdkError::new(
                SdkErrorReason::Internal,
                "Received an invalid response from the server",
                false,
            );
            self.transport.report_error(&error);
            error
        })
    }
}
