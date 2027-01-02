use crate::web::management::brand_assets::normalization;
use crate::web::management::step_up::{DisabledManagementStepUpProvider, ManagementStepUpProvider};
use sqlx::PgPool;
use std::sync::Arc;

use crate::config::{ConfigError, RuntimeStateNamespace};
use crate::device_authz::VerificationRateLimiter;

use super::config::ManagementConfig;
use super::session_store::ManagementSessionStore;

#[derive(Clone)]
pub struct ManagementState {
    pub cfg: Arc<ManagementConfig>,
    pub(crate) database: Option<PgPool>,
    pub(in crate::web::management) brand_normalizers: Arc<tokio::sync::Semaphore>,
    pub(in crate::web::management) sessions: Arc<ManagementSessionStore>,
    pub(in crate::web::management) login_rate_limiter: Arc<VerificationRateLimiter>,
    pub(in crate::web::management) recovery_lookup_limiter: Arc<VerificationRateLimiter>,
    pub(in crate::web::management) step_up: Arc<dyn ManagementStepUpProvider>,
    pub(crate) local_auth_trust_replica:
        Option<Arc<crate::web::management::local_auth_trust::replica::LocalAuthTrustReplica>>,
    pub(crate) local_auth_runtime_policy: Option<Arc<crate::management::types::PolicyDocument>>,
}

impl ManagementState {
    /// Build process-local management state for tests.
    ///
    /// Production code should use [`Self::try_from_env_with_database`] so DB-backed management
    /// policy and shared runtime-state policy are applied.
    #[doc(hidden)]
    #[cfg(test)]
    #[must_use]
    pub fn new_process_local_for_tests() -> Self {
        let cfg = ManagementConfig::new_process_local_for_tests();
        let sessions = ManagementSessionStore::new_process_local_with_limits(
            cfg.session_ttl_secs,
            cfg.max_sessions,
        );
        Self {
            cfg: Arc::new(cfg),
            database: None,
            sessions: Arc::new(sessions),
            brand_normalizers: normalization::slots(),
            login_rate_limiter: Arc::new(VerificationRateLimiter::new_process_local_for_tests()),
            recovery_lookup_limiter: Arc::new(
                VerificationRateLimiter::new_process_local_for_tests(),
            ),
            step_up: Arc::new(DisabledManagementStepUpProvider),
            local_auth_trust_replica: None,
            local_auth_runtime_policy: None,
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_step_up_provider(mut self, provider: Arc<dyn ManagementStepUpProvider>) -> Self {
        self.step_up = provider;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_management_rp_id(mut self, rp_id: Option<String>) -> Self {
        let mut cfg = (*self.cfg).clone();
        cfg.management_rp_id = rp_id;
        self.cfg = Arc::new(cfg);
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_rc8_totp_sha1_contract_confirmed(mut self, confirmed: bool) -> Self {
        let mut cfg = (*self.cfg).clone();
        cfg.rc8_totp_sha1_contract_confirmed = confirmed;
        self.cfg = Arc::new(cfg);
        self
    }

    pub async fn try_from_env_with_database(
        pool: &PgPool,
        runtime_state_namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        let cfg = ManagementConfig::try_from_env_with_database(pool).await?;
        Self::try_from_config(cfg, pool, runtime_state_namespace)
    }

    fn try_from_config(
        cfg: ManagementConfig,
        pool: &PgPool,
        runtime_state_namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        let sessions =
            ManagementSessionStore::from_postgres(&cfg, pool.clone(), runtime_state_namespace)?;
        let local_auth_trust_replica = match (&cfg.local_auth_replica_id, &cfg.local_auth_trust_receipt) {
            (Some(id), Some(path)) => Some(Arc::new(crate::web::management::local_auth_trust::replica::LocalAuthTrustReplica::from_receipt(id, &cfg.local_auth_expected_replica_ids, path)
                .map_err(|error| ConfigError::InvalidValue {
                    key: "AEGAEON_LOCAL_AUTH_TRUST_RECEIPT".to_string(), value: "<persistent receipt>".to_string(), reason: error.to_string(),
                })?)),
            _ => None,
        };
        Ok(Self {
            cfg: Arc::new(cfg),
            database: None,
            sessions: Arc::new(sessions),
            brand_normalizers: normalization::PROCESS_SLOTS.clone(),
            login_rate_limiter: Arc::new(VerificationRateLimiter::from_postgres(
                pool.clone(),
                runtime_state_namespace,
                "management-login",
            )),
            recovery_lookup_limiter: Arc::new(VerificationRateLimiter::from_postgres(
                pool.clone(),
                runtime_state_namespace,
                "management-recovery-lookup",
            )),
            step_up: Arc::new(DisabledManagementStepUpProvider),
            local_auth_trust_replica,
            local_auth_runtime_policy: None,
        })
    }

    #[cfg(test)]
    pub fn cleanup_login_rate_limiter(&self) {
        self.try_cleanup_login_rate_limiter()
            .expect("test management login rate limiter cleanup should succeed");
    }

    pub(crate) async fn cleanup_sessions_async(&self) -> Result<(), String> {
        self.sessions.cleanup_async().await
    }

    pub(crate) async fn cleanup_login_rate_limiter_async(&self) -> Result<(), String> {
        self.login_rate_limiter.clone().cleanup_async().await
    }

    pub fn try_cleanup_login_rate_limiter(&self) -> Result<(), String> {
        self.login_rate_limiter.try_cleanup_expired()
    }
}
