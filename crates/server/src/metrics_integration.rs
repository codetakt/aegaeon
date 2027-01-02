use aegaeon_observability::metrics::OAuthMetrics;
use prometheus::{
    register_gauge_vec, register_histogram, register_int_counter, register_int_counter_vec,
};
use std::sync::{Arc, OnceLock};
use tokio::time::{interval, Duration};

use crate::metrics_support::{
    metric_or_local, OptionalCounter, OptionalGaugeVec, OptionalHistogram,
};

/// OAuth metrics integration for server flows
pub struct MetricsIntegration {
    pub metrics: Arc<OAuthMetrics>,
}

static GLOBAL_INTEGRATION: OnceLock<Arc<MetricsIntegration>> = OnceLock::new();

fn int_counter_metric(name: &str, help: &str) -> OptionalCounter {
    OptionalCounter::new(metric_or_local(
        register_int_counter!(name, help),
        name,
        || prometheus::IntCounter::with_opts(prometheus::Opts::new(name, help)),
    ))
}

fn histogram_metric(name: &str, help: &str, buckets: Vec<f64>) -> OptionalHistogram {
    OptionalHistogram::new(metric_or_local(
        register_histogram!(name, help, buckets.clone()),
        name,
        || {
            prometheus::Histogram::with_opts(
                prometheus::HistogramOpts::new(name, help).buckets(buckets),
            )
        },
    ))
}

fn gauge_vec_metric(name: &str, help: &str, labels: &[&str]) -> OptionalGaugeVec {
    OptionalGaugeVec::new(metric_or_local(
        register_gauge_vec!(name, help, labels),
        name,
        || prometheus::GaugeVec::new(prometheus::Opts::new(name, help), labels),
    ))
}

pub const MDS_EXPIRY_WARNING_THRESHOLD_SECS: i64 = 7 * 86_400;
pub const CRL_EXPIRY_WARNING_THRESHOLD_SECS: i64 = 48 * 3_600;

static WEBAUTHN_MDS_SECONDS_UNTIL_STALE: std::sync::LazyLock<OptionalGaugeVec> =
    std::sync::LazyLock::new(|| {
        gauge_vec_metric(
            "aegaeon_webauthn_mds_seconds_until_stale",
            "Seconds remaining until the Environment's active FIDO MDS v3.1 snapshot reaches nextUpdate UTC midnight",
            &["environment_id"],
        )
    });

static WEBAUTHN_MDS_SNAPSHOT_SERIAL: std::sync::LazyLock<OptionalGaugeVec> =
    std::sync::LazyLock::new(|| {
        gauge_vec_metric(
            "aegaeon_webauthn_mds_snapshot_serial",
            "Serial number (no) of the Environment's active FIDO MDS v3.1 snapshot",
            &["environment_id"],
        )
    });

static WEBAUTHN_MDS_STALE: std::sync::LazyLock<OptionalGaugeVec> = std::sync::LazyLock::new(|| {
    gauge_vec_metric(
            "aegaeon_webauthn_mds_stale",
            "1 when the Environment's active FIDO MDS v3.1 snapshot is stale or its signer is revoked, 0 otherwise",
            &["environment_id"],
        )
});

static WEBAUTHN_CRL_MIN_SECONDS_UNTIL_EXPIRED: std::sync::LazyLock<OptionalGaugeVec> =
    std::sync::LazyLock::new(|| {
        gauge_vec_metric(
            "aegaeon_webauthn_crl_min_seconds_until_expired",
            "Minimum seconds remaining until any active offline WebAuthn MDS or attestation CRL expires",
            &["environment_id"],
        )
    });

static WEBAUTHN_CRL_EXPIRED: std::sync::LazyLock<OptionalGaugeVec> = std::sync::LazyLock::new(
    || {
        gauge_vec_metric(
            "aegaeon_webauthn_crl_expired",
            "1 when one or more active offline WebAuthn MDS or attestation CRLs have expired, 0 otherwise",
            &["environment_id"],
        )
    },
);

#[derive(Clone, Copy, Debug)]
pub struct LocalAuthTrustExpirationSample {
    pub mds_serial: Option<u64>,
    pub mds_seconds_until_stale: Option<i64>,
    pub mds_stale: bool,
    pub crl_min_seconds_until_expired: Option<i64>,
    pub crl_any_expired: bool,
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Prometheus gauge values use f64; MDS serials and epoch durations are well below 2^53"
)]
pub fn record_local_auth_trust_expiration(
    environment_id: uuid::Uuid,
    sample: LocalAuthTrustExpirationSample,
) {
    let env_label = environment_id.to_string();
    let labels = [env_label.as_str()];
    if let Some(serial) = sample.mds_serial {
        WEBAUTHN_MDS_SNAPSHOT_SERIAL
            .with_label_values(&labels)
            .set(serial as f64);
    }
    if let Some(remaining) = sample.mds_seconds_until_stale {
        WEBAUTHN_MDS_SECONDS_UNTIL_STALE
            .with_label_values(&labels)
            .set(remaining as f64);
        if sample.mds_stale || remaining <= MDS_EXPIRY_WARNING_THRESHOLD_SECS {
            tracing::warn!(
                target: "local_auth_trust_expiration",
                %environment_id,
                mds_serial = ?sample.mds_serial,
                seconds_until_stale = remaining,
                stale = sample.mds_stale,
                runbook = "Rotate offline FIDO MDS v3.1 snapshot via POST /api/v1/teams/{teamId}/environments/{environmentId}/localAuthMdsSnapshots before nextUpdate 00:00:00 UTC",
                "offline FIDO MDS snapshot is stale or approaching nextUpdate cutoff"
            );
        }
    } else {
        WEBAUTHN_MDS_SECONDS_UNTIL_STALE.clear_sample(&labels);
    }
    WEBAUTHN_MDS_STALE
        .with_label_values(&labels)
        .set(if sample.mds_stale { 1.0 } else { 0.0 });

    if let Some(min_crl_secs) = sample.crl_min_seconds_until_expired {
        WEBAUTHN_CRL_MIN_SECONDS_UNTIL_EXPIRED
            .with_label_values(&labels)
            .set(min_crl_secs as f64);
        if sample.crl_any_expired || min_crl_secs <= CRL_EXPIRY_WARNING_THRESHOLD_SECS {
            tracing::warn!(
                target: "local_auth_trust_expiration",
                %environment_id,
                min_seconds_until_expired = min_crl_secs,
                expired = sample.crl_any_expired,
                runbook = "Refresh offline MDS and attestation CRLs via POST /api/v1/teams/{teamId}/environments/{environmentId}/localAuthCrls before nextUpdate",
                "offline WebAuthn CRL is expired or approaching nextUpdate cutoff"
            );
        }
    } else {
        WEBAUTHN_CRL_MIN_SECONDS_UNTIL_EXPIRED.clear_sample(&labels);
    }
    WEBAUTHN_CRL_EXPIRED
        .with_label_values(&labels)
        .set(if sample.crl_any_expired { 1.0 } else { 0.0 });
}

static REFRESH_BINDINGS_TOTAL: std::sync::LazyLock<OptionalCounter> =
    std::sync::LazyLock::new(|| {
        int_counter_metric(
            "oauth_refresh_token_bindings_total",
            "Number of access tokens bound to refresh tokens",
        )
    });
static REFRESH_ROTATION_CONFLICTS: std::sync::LazyLock<OptionalCounter> =
    std::sync::LazyLock::new(|| {
        int_counter_metric(
            "oauth_refresh_token_rotation_conflicts_total",
            "Count of refresh tokens reused after rotation",
        )
    });
static REFRESH_CASCADE_REVOKED: std::sync::LazyLock<OptionalCounter> =
    std::sync::LazyLock::new(|| {
        int_counter_metric(
            "oauth_refresh_cascade_revoked_total",
            "Total number of access tokens revoked via refresh-token cascade",
        )
    });
static REFRESH_CASCADE_SIZE: std::sync::LazyLock<OptionalHistogram> =
    std::sync::LazyLock::new(|| {
        histogram_metric(
            "oauth_refresh_cascade_size",
            "Distribution of cascade revocation set size",
            vec![1.0, 2.0, 5.0, 10.0, 20.0],
        )
    });

// Fixed reason/stage labels; no request identifiers or secrets.
static ORGANIZATION_REFUSALS: std::sync::LazyLock<crate::metrics_support::OptionalCounterVec> =
    std::sync::LazyLock::new(|| {
        let name = "aegaeon_organization_admission_refusals_total";
        let help = "Organizations refusals by reason and execution stage";
        crate::metrics_support::OptionalCounterVec::new(metric_or_local(
            register_int_counter_vec!(name, help, &["reason", "stage"]),
            name,
            || {
                prometheus::IntCounterVec::new(
                    prometheus::Opts::new(name, help),
                    &["reason", "stage"],
                )
            },
        ))
    });

pub(crate) fn record_organization_refusal(
    error: &crate::organizations::witness::Error,
    started: bool,
) {
    ORGANIZATION_REFUSALS
        .with_label_values(&[
            error.reason_code(),
            if started { "execution" } else { "admission" },
        ])
        .inc();
}

impl MetricsIntegration {
    #[must_use]
    pub fn new(metrics: Arc<OAuthMetrics>) -> Self {
        Self { metrics }
    }

    /// Register this instance so lower layers can publish metrics without plumbing references.
    pub fn register_global(instance: &Arc<MetricsIntegration>) {
        let _ = GLOBAL_INTEGRATION.set(Arc::clone(instance));
    }

    pub fn with_global<F, R>(f: F) -> Option<R>
    where
        F: FnOnce(&MetricsIntegration) -> R,
    {
        GLOBAL_INTEGRATION.get().map(|instance| f(instance))
    }

    /// Start background task to update rate metrics
    pub fn start_metrics_updater(metrics: Arc<OAuthMetrics>) {
        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(10));

            loop {
                interval.tick().await;
                metrics.update_rate_metrics();
            }
        });
    }

    /// Record `DPoP` validation attempt
    pub fn record_dpop_validation(&self, success: bool, reason: Option<&str>) {
        // Note: Don't increment token_operations here as it's already done
        // in the endpoint handlers when we know the actual token type

        if !success {
            let failure_reason = reason.unwrap_or("unknown");
            self.metrics.record_dpop_failure(failure_reason);
        }
    }

    /// Record `DPoP` validation attempt with token type
    pub fn record_dpop_validation_with_type(
        &self,
        token_type: &str,
        success: bool,
        reason: Option<&str>,
    ) {
        self.metrics
            .token_operations
            .with_label_values(&["dpop_bound", token_type])
            .inc();

        if !success {
            let failure_reason = reason.unwrap_or("unknown");
            self.metrics.record_dpop_failure(failure_reason);
        }
    }

    /// Record PKCE verification attempt
    pub fn record_pkce_verification(&self, client_id: &str, success: bool) {
        // Only record PKCE-specific metrics, not auth attempts
        // Auth attempts are tracked separately in the token endpoint
        if !success {
            self.metrics.record_pkce_mismatch(client_id);
        }
    }

    /// Record PAR request
    pub fn record_par_request(&self, client_id: &str, success: bool) {
        self.metrics.record_par_request(client_id, success);
    }

    /// Record token introspection
    pub fn record_introspection(&self, token_type: &str, active: bool) {
        self.metrics.record_introspection(token_type, active);
    }

    /// Record token revocation
    pub fn record_revocation(&self, token_type: &str, success: bool) {
        self.metrics.record_revocation(token_type, success);
    }

    /// Record authorization attempt
    pub fn record_auth_attempt(&self, grant_type: &str, client_id: &str, success: bool) {
        // Record for specific client
        self.metrics
            .record_auth_attempt(grant_type, client_id, success);
        // Also record for "all" to track total attempts
        self.metrics.record_auth_attempt(grant_type, "all", success);
    }

    /// Record resource endpoint access outcome
    pub fn record_resource_access(&self, mode: &str, success: bool, reason: Option<&str>) {
        self.metrics
            .token_operations
            .with_label_values(&["resource_access", mode])
            .inc();

        let status = if success {
            "success".to_string()
        } else {
            reason.unwrap_or("failure").to_string()
        };

        self.metrics
            .resource_requests
            .with_label_values(&[mode, &status])
            .inc();

        if !success && mode == "dpop" {
            self.metrics
                .record_dpop_failure(reason.unwrap_or("unknown"));
        }
    }

    pub fn record_sender_binding_failure(&self, reason: &str) {
        self.metrics.record_sender_binding_failure(reason);
    }

    pub fn record_refresh_policy_violation(&self, reason: &str) {
        self.metrics.record_refresh_policy_violation(reason);
    }

    pub fn record_stepup_event(&self, event: &str) {
        self.metrics.record_stepup_event(event);
    }

    pub fn record_oauth_profile_operation(&self, operation: &str, status: &str) {
        self.metrics
            .record_oauth_profile_operation(operation, status);
    }

    pub fn record_oauth_profile_usage(&self, profile_type: &str, endpoint: &str) {
        self.metrics
            .record_oauth_profile_usage(profile_type, endpoint);
    }

    pub fn record_oauth_profile_rejection(&self, profile_type: &str, reason: &str, endpoint: &str) {
        self.metrics
            .record_oauth_profile_rejection(profile_type, reason, endpoint);
    }

    pub fn record_refresh_binding(&self) {
        REFRESH_BINDINGS_TOTAL.inc();
    }

    pub fn record_refresh_rotation_conflict(&self) {
        REFRESH_ROTATION_CONFLICTS.inc();
    }

    pub fn record_refresh_cascade(&self, revoked_children: usize) {
        if revoked_children > 0 {
            REFRESH_CASCADE_REVOKED.inc_by(revoked_children as u64);
            let bucket_value = match u32::try_from(revoked_children) {
                Ok(value) => f64::from(value),
                Err(_) => f64::from(u32::MAX),
            };
            REFRESH_CASCADE_SIZE.observe(bucket_value);
        }
    }
}

#[cfg(test)]
mod recovery_metrics_tests {
    use super::*;

    #[test]
    fn sender_and_refresh_failures_increment_separate_counters(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let metrics = Arc::new(OAuthMetrics::new(&prometheus::Registry::new())?);
        let integration = MetricsIntegration::new(metrics.clone());
        let sender = metrics
            .sender_binding_failures
            .with_label_values(&["binding"]);
        let refresh = metrics
            .refresh_policy_violations
            .with_label_values(&["policy"]);
        integration.record_sender_binding_failure("binding");
        assert_eq!((sender.get(), refresh.get()), (1.0, 0.0));
        integration.record_refresh_policy_violation("policy");
        assert_eq!((sender.get(), refresh.get()), (1.0, 1.0));
        Ok(())
    }

    #[test]
    fn organization_refusal_metrics_use_fixed_labels_without_storage_error_text() {
        let error = crate::organizations::witness::Error::Storage(sqlx::Error::Protocol(
            "postgresql://secret@example.invalid/private".into(),
        ));
        record_organization_refusal(&error, false);
        record_organization_refusal(
            &crate::organizations::witness::Error::CapacityExhausted,
            true,
        );
        let family = prometheus::gather()
            .into_iter()
            .find(|f| f.name() == "aegaeon_organization_admission_refusals_total")
            .unwrap();
        for metric in &family.metric {
            let labels: Vec<_> = metric
                .label
                .iter()
                .map(|label| (label.name(), label.value()))
                .collect();
            assert_eq!(labels.len(), 2);
            assert!(labels.iter().any(
                |(name, value)| *name == "stage" && matches!(*value, "admission" | "execution")
            ));
            assert!(labels.iter().all(|(_, value)| !value.contains("secret")));
        }
    }
}

// Both label dimensions are fixed by the session store, never by request input.
static MANAGEMENT_SESSION_FAILURES: std::sync::LazyLock<
    crate::metrics_support::OptionalCounterVec,
> = std::sync::LazyLock::new(|| {
    let name = "aegaeon_management_session_failures_total";
    let help = "Management session operation failures by operation and failure class";
    crate::metrics_support::OptionalCounterVec::new(metric_or_local(
        register_int_counter_vec!(name, help, &["operation", "class"]),
        name,
        || {
            prometheus::IntCounterVec::new(
                prometheus::Opts::new(name, help),
                &["operation", "class"],
            )
        },
    ))
});

pub(crate) fn record_management_session_failure(operation: &'static str, class: &'static str) {
    MANAGEMENT_SESSION_FAILURES
        .with_label_values(&[operation, class])
        .inc();
}

pub(crate) fn record_required_local_auth_trust_failure() {
    static FAILURES: std::sync::LazyLock<OptionalCounter> = std::sync::LazyLock::new(|| {
        int_counter_metric(
            "aegaeon_local_auth_trust_required_sync_failures_total",
            "Required offline trust synchronization failures",
        )
    });
    FAILURES.inc();
}

/// Optional offline trust is unavailable without stopping unrelated flows.
pub(crate) fn record_optional_local_auth_trust_failure() {
    static FAILURES: std::sync::LazyLock<OptionalCounter> = std::sync::LazyLock::new(|| {
        int_counter_metric(
            "aegaeon_local_auth_trust_optional_sync_failures_total",
            "Optional offline trust synchronization failures",
        )
    });
    FAILURES.inc();
}
