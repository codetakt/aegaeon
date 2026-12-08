#[cfg(test)]
use crate::authcode::code_store::AuthCodeSnapshot;
#[cfg(test)]
use crate::authcode::code_store::InMemoryAuthCodeBackend;
use crate::authcode::code_store::{
    AuthCodeBackend, AuthCodeExchangeLock, AuthCodeRedisCommitContext, AuthCodeStorageError,
    AuthorizationCodeOneTimeInputCommit, RedisAuthCodeBackend, StoreCodeError,
    StoredAuthorizationCode,
};
use crate::authcode::types::AuthorizationCode;
#[cfg(test)]
use crate::config::DEFAULT_AUTHORIZATION_CODE_TTL_SECS;
use crate::config::{require_shared_runtime_store_url, ConfigError, RuntimeStateNamespace};
use std::sync::Arc;
use std::time::Duration;

/// Default process-local store TTL for tests (matches authorization code lifetime).
#[cfg(test)]
const DEFAULT_AUTH_CODE_STORE_TTL_SECS: u64 = DEFAULT_AUTHORIZATION_CODE_TTL_SECS;

fn log_auth_code_storage_error(error: &AuthCodeStorageError, operation: &str) {
    tracing::error!(error = %error, operation, "authorization code store operation failed");
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "this function is an owned Result::map_err callback"
)]
fn auth_code_store_worker_error(
    error: crate::organizations::request_work::async_store::WorkerError,
) -> StoreCodeError {
    StoreCodeError::Storage(AuthCodeStorageError::BackendUnavailable(format!(
        "authorization code store worker failed: {error}"
    )))
}

/// Thread-safe authorization code store with single-use enforcement and TTL-based cleanup
#[derive(Clone)]
pub struct AuthCodeStore {
    pub(super) backend: Arc<dyn AuthCodeBackend>,
}

impl AuthCodeStore {
    pub(crate) fn is_postgres(&self) -> bool {
        self.backend.postgres().is_some()
    }

    pub async fn observation_counts_async(&self) -> Result<(usize, usize), String> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .observation_counts()
                .await
                .map_err(|error| error.to_string());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            Ok((store.try_state_count()?, store.try_nonce_count()?))
        })
        .await
        .map_err(|error| error.to_string())?
    }

    pub fn from_postgres(
        database: super::PostgresGrantDatabase,
        observation_ttl: Duration,
    ) -> Result<Self, String> {
        Ok(Self {
            backend: Arc::new(
                crate::authcode::code_store::PostgresAuthCodeBackend::new(
                    database,
                    observation_ttl,
                )
                .map_err(|error| error.to_string())?,
            ),
        })
    }

    pub async fn cleanup_async(&self) -> Result<(), String> {
        if let Some(backend) = self.backend.postgres() {
            return backend.cleanup().await.map_err(|error| error.to_string());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.try_cleanup_expired()
        })
        .await
        .map_err(|error| error.to_string())?
    }

    #[cfg(test)]
    fn new_process_local_with_ttl(state_nonce_ttl: Duration) -> Self {
        Self {
            backend: Arc::new(InMemoryAuthCodeBackend::new(state_nonce_ttl)),
        }
    }

    /// Create a process-local authorization-code/state/nonce store for tests.
    ///
    /// Production code should use [`Self::try_from_shared_store_env_with_ttl`] so shared runtime
    /// state is required and the TTL comes from the management configuration snapshot.
    #[doc(hidden)]
    #[cfg(test)]
    #[must_use]
    pub fn new_process_local_for_tests() -> Self {
        Self::new_process_local_with_ttl(Duration::from_secs(DEFAULT_AUTH_CODE_STORE_TTL_SECS))
    }

    /// Create a process-local authorization-code/state/nonce store with a custom TTL for tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_process_local_with_ttl_for_tests(state_nonce_ttl: Duration) -> Self {
        Self::new_process_local_with_ttl(state_nonce_ttl)
    }

    pub fn try_from_shared_store_env_with_ttl(
        state_nonce_ttl: Duration,
        runtime_state_namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        let url = require_shared_runtime_store_url(
            "authorization-code/state/nonce store",
            "AEGAEON_AUTH_CODE_REDIS_URL",
        )?;
        let backend =
            RedisAuthCodeBackend::new(url.as_str(), state_nonce_ttl, runtime_state_namespace)
                .map_err(|err| ConfigError::InvalidValue {
                    key: url.env_key().to_string(),
                    value: "[redacted]".to_string(),
                    reason: err.to_string(),
                })?;
        tracing::info!("authorization code store backend: redis");
        let backend = Arc::new(backend) as Arc<dyn AuthCodeBackend>;
        Ok(Self { backend })
    }

    /// Obtain a consistent snapshot of the current store
    #[must_use]
    #[cfg(test)]
    pub fn snapshot(&self) -> AuthCodeSnapshot {
        self.try_snapshot()
            .expect("test authorization code store snapshot should succeed")
    }

    /// Obtain a consistent snapshot of the current store, reporting backend failures.
    #[cfg(test)]
    pub fn try_snapshot(&self) -> Result<AuthCodeSnapshot, String> {
        self.backend.snapshot().map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "snapshot");
            message
        })
    }

    /// Inspect an authorization code without marking it as used, reporting backend failures.
    pub fn try_get_code(&self, code_str: &str) -> Result<Option<AuthorizationCode>, String> {
        self.backend.get_code(code_str).map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "get_code");
            message
        })
    }

    pub(in crate::authcode) fn try_get_code_for_exchange(
        &self,
        code_str: &str,
    ) -> Result<Option<StoredAuthorizationCode>, String> {
        self.backend
            .get_code_for_exchange(code_str)
            .map_err(|error| {
                log_auth_code_storage_error(&error, "get_code_for_exchange");
                error.to_string()
            })
    }

    pub(in crate::authcode) async fn try_get_code_for_exchange_async(
        &self,
        code_str: String,
    ) -> Result<Option<StoredAuthorizationCode>, String> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .read(&code_str)
                .await
                .map_err(|error| error.to_string());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.try_get_code_for_exchange(&code_str)
        })
        .await
        .map_err(|err| format!("authorization code store worker failed: {err}"))?
    }

    /// Inspect an authorization code on the blocking worker pool.
    pub async fn try_get_code_async(
        &self,
        code_str: String,
    ) -> Result<Option<AuthorizationCode>, String> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .read(&code_str)
                .await
                .map(|stored| stored.map(|stored| stored.into_parts().0))
                .map_err(|error| error.to_string());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.try_get_code(&code_str)
        })
        .await
        .map_err(|err| format!("authorization code store worker failed: {err}"))?
    }

    /// Store a distinct authorization code and refresh state/nonce observations.
    ///
    /// # Errors
    ///
    /// Returns an error for code collisions, expired codes or backend failures.
    /// Repeated RP state/nonce values do not reject issuance.
    pub(in crate::authcode) fn store_code_typed(
        &self,
        code: AuthorizationCode,
    ) -> Result<String, StoreCodeError> {
        self.backend.store_code(code)
    }

    pub fn store_code(&self, code: AuthorizationCode) -> Result<String, String> {
        self.store_code_typed(code).map_err(|err| err.to_string())
    }

    pub(in crate::authcode) fn store_code_with_one_time_inputs_typed(
        &self,
        code: AuthorizationCode,
        one_time_inputs: AuthorizationCodeOneTimeInputCommit,
    ) -> Result<String, StoreCodeError> {
        self.backend
            .store_code_with_one_time_inputs(code, one_time_inputs)
    }

    /// Store an authorization code on the blocking worker pool.
    pub async fn store_code_async(&self, code: AuthorizationCode) -> Result<String, String> {
        self.store_code_typed_async(code)
            .await
            .map_err(|err| err.to_string())
    }

    pub(in crate::authcode) async fn store_code_typed_async(
        &self,
        code: AuthorizationCode,
    ) -> Result<String, StoreCodeError> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .issue(code, AuthorizationCodeOneTimeInputCommit::default())
                .await;
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.store_code_typed(code)
        })
        .await
        .map_err(auth_code_store_worker_error)?
    }

    pub(in crate::authcode) async fn store_code_with_one_time_inputs_typed_async(
        &self,
        code: AuthorizationCode,
        one_time_inputs: AuthorizationCodeOneTimeInputCommit,
        browser: crate::web::OfflineBrowser<'_>,
    ) -> Result<String, StoreCodeError> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .issue_with_browser(code, one_time_inputs, Some(browser))
                .await;
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.store_code_with_one_time_inputs_typed(code, one_time_inputs)
        })
        .await
        .map_err(auth_code_store_worker_error)?
    }

    /// Use authorization code with single-use enforcement, reporting backend failures.
    pub fn try_use_code(&self, code_str: &str) -> Result<Option<AuthorizationCode>, String> {
        self.backend.use_code(code_str).map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "use_code");
            message
        })
    }

    #[cfg(test)]
    pub(in crate::authcode) fn try_use_code_matching_payload(
        &self,
        code_str: &str,
        expected_payload: &str,
    ) -> Result<Option<AuthorizationCode>, String> {
        self.backend
            .use_code_if_payload_matches(code_str, expected_payload)
            .map_err(|error| {
                let message = error.to_string();
                log_auth_code_storage_error(&error, "use_code_if_payload_matches");
                message
            })
    }

    pub(in crate::authcode) fn redis_commit_context(
        &self,
        code_str: &str,
    ) -> Option<AuthCodeRedisCommitContext> {
        self.backend.redis_commit_context(code_str)
    }

    pub(in crate::authcode) fn acquire_exchange_lock(
        &self,
        code_str: &str,
    ) -> Result<AuthCodeExchangeLock, String> {
        self.backend
            .acquire_exchange_lock(code_str)
            .map_err(|error| {
                let message = error.to_string();
                log_auth_code_storage_error(&error, "acquire_exchange_lock");
                message
            })
    }

    pub(in crate::authcode) async fn acquire_exchange_lock_async(
        &self,
        code_str: String,
    ) -> Result<AuthCodeExchangeLock, String> {
        if self.backend.postgres().is_some() {
            return Ok(AuthCodeExchangeLock::noop());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.acquire_exchange_lock(&code_str)
        })
        .await
        .map_err(|err| format!("authorization code exchange lock worker failed: {err}"))?
    }

    /// Use an authorization code on the blocking worker pool.
    pub async fn try_use_code_async(
        &self,
        code_str: String,
    ) -> Result<Option<AuthorizationCode>, String> {
        if let Some(backend) = self.backend.postgres() {
            return backend
                .consume(&code_str)
                .await
                .map_err(|error| error.to_string());
        }
        let store = self.clone();
        crate::organizations::request_work::async_store::blocking(move || {
            store.try_use_code(&code_str)
        })
        .await
        .map_err(|err| format!("authorization code store worker failed: {err}"))?
    }

    /// Clean up expired codes, states, and nonces
    #[cfg(test)]
    pub fn cleanup_expired(&self) {
        self.try_cleanup_expired()
            .expect("test authorization code cleanup should succeed");
    }

    /// Clean up expired codes, states, and nonces, reporting backend failures.
    pub fn try_cleanup_expired(&self) -> Result<(), String> {
        self.backend.cleanup_expired().map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "cleanup_expired");
            message
        })
    }

    /// Count distinct state values retained since their last observation, not transactions.
    #[must_use]
    #[cfg(test)]
    pub fn state_count(&self) -> usize {
        self.try_state_count()
            .expect("test authorization code state count should succeed")
    }

    /// Count distinct state observations, reporting backend failures.
    pub fn try_state_count(&self) -> Result<usize, String> {
        self.backend.state_count().map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "state_count");
            message
        })
    }

    /// Count distinct nonce values retained since their last observation, not transactions.
    #[must_use]
    #[cfg(test)]
    pub fn nonce_count(&self) -> usize {
        self.try_nonce_count()
            .expect("test authorization code nonce count should succeed")
    }

    /// Count distinct nonce observations, reporting backend failures.
    pub fn try_nonce_count(&self) -> Result<usize, String> {
        self.backend.nonce_count().map_err(|error| {
            let message = error.to_string();
            log_auth_code_storage_error(&error, "nonce_count");
            message
        })
    }

    /// Verify state matches
    #[must_use]
    #[cfg(test)]
    pub fn verify_state(&self, request_state: Option<&str>, response_state: Option<&str>) -> bool {
        match (request_state, response_state) {
            (Some(s1), Some(s2)) => s1 == s2,
            (None, None) => true,
            _ => false,
        }
    }
}
