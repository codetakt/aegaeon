mod postgres;
#[cfg(test)]
mod process_local;
mod redis_backend;
mod scripts;
mod stored_code;
pub(in crate::authcode) use postgres::PostgresAuthCodeBackend;

pub(in crate::authcode) use stored_code::StoredAuthorizationCode;

#[cfg(test)]
pub(super) use self::process_local::InMemoryAuthCodeBackend;
pub(super) use self::redis_backend::RedisAuthCodeBackend;

use super::types::AuthorizationCode;
#[cfg(test)]
use super::types::AuthorizationCodeInput;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};
use thiserror::Error;

const AUTH_CODE_EXCHANGE_LOCK_TTL_MS: u64 = 30_000;
const AUTH_CODE_EXCHANGE_LOCK_RETRIES: usize = 100;
const AUTH_CODE_EXCHANGE_LOCK_RETRY_DELAY_MS: u64 = 20;

#[derive(Clone, Debug, Default)]
pub struct AuthCodeSnapshot {
    pub codes: HashMap<String, AuthorizationCode>,
    /// Distinct state values retained since their most recent successful issuance.
    /// The historical field name is preserved; membership does not reject issuance.
    pub used_states: HashSet<String>,
    /// Distinct nonce observations, not transactions or prevented replay attacks.
    pub used_nonces: HashSet<String>,
    pub version: u64,
}

#[derive(Debug, Error)]
pub(in crate::authcode) enum AuthCodeStorageError {
    #[error("authorization code store backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("authorization code store TTL cannot be represented")]
    RetentionOverflow,

    #[error("authorization code payload cannot be serialized: {0}")]
    Serialize(String),

    #[cfg(test)]
    #[error("authorization code payload changed before grant commit")]
    PayloadMismatch,
}

#[derive(Debug, Error)]
pub(in crate::authcode) enum StoreCodeError {
    #[error("offline approval is no longer current")]
    OfflineApprovalInactive,
    #[error("offline consent authority unavailable")]
    OfflineAuthorityUnavailable,

    #[error("Authorization code already exists")]
    CodeCollision,

    #[error("Authorization code is already expired")]
    Expired,

    #[error("Pushed authorization request is missing or already consumed")]
    PushedAuthorizationRequestMissing,

    #[error("Request Object jti already used")]
    RequestObjectJtiReplay,

    #[error(transparent)]
    Storage(#[from] AuthCodeStorageError),
}

pub(in crate::authcode) struct AuthCodeRedisCommitContext {
    pub(in crate::authcode) url: std::sync::Arc<str>,
    pub(in crate::authcode) code_key: String,
    pub(in crate::authcode) version_key: String,
}

#[derive(Clone, Debug)]
pub(crate) enum ParAuthorizationCodeCommit {
    Redis {
        url: std::sync::Arc<str>,
        request_key: String,
        reservation_key: String,
        expected_continuation: String,
    },
    Postgres {
        database: super::store::PostgresGrantDatabase,
        request_digest: [u8; 32],
        expected_continuation: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum RequestObjectJtiAuthorizationCodeCommit {
    Redis {
        url: std::sync::Arc<str>,
        key: String,
        ttl_ms: i64,
    },
    Postgres {
        database: super::store::PostgresGrantDatabase,
        digest: [u8; 32],
        client_digest: [u8; 32],
        ttl_ms: i64,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AuthorizationCodeOneTimeInputCommit {
    pub(crate) par: Option<ParAuthorizationCodeCommit>,
    pub(crate) request_object_jti: Option<RequestObjectJtiAuthorizationCodeCommit>,
}

impl AuthorizationCodeOneTimeInputCommit {
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.par.is_none() && self.request_object_jti.is_none()
    }
}

pub(in crate::authcode) struct AuthCodeExchangeLock {
    inner: Option<OwnedExchangeLockRelease>,
}

struct OwnedExchangeLockRelease {
    inner: Option<AuthCodeExchangeLockInner>,
    owner: Option<crate::organizations::request_work::Admission>,
    finished: bool,
}

impl OwnedExchangeLockRelease {
    fn new(inner: AuthCodeExchangeLockInner) -> Self {
        Self {
            inner: Some(inner),
            owner: crate::redis_io::organization::current_admission(),
            finished: false,
        }
    }

    fn run(mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let result = if let Some(owner) = self.owner.clone() {
            crate::redis_io::organization::with_owner(owner, move || {
                release_exchange_lock_inner(inner)
            })
            .map_err(|error| error.to_string())
            .and_then(|result| result.map_err(|error| error.to_string()))
        } else {
            release_exchange_lock_inner(inner).map_err(|error| error.to_string())
        };
        self.finished = result.is_ok();
        if let Err(error) = result {
            tracing::warn!(target: "authcode", error = %error, "authorization-code exchange lock cleanup admission unavailable");
        }
    }
}

impl Drop for OwnedExchangeLockRelease {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(owner) = &self.owner {
                owner.close_until_restart();
            }
        }
    }
}

enum AuthCodeExchangeLockInner {
    Noop,
    Redis {
        backend: Box<RedisAuthCodeBackend>,
        lock_key: String,
        lock_token: String,
    },
}

impl AuthCodeExchangeLock {
    pub(in crate::authcode) fn noop() -> Self {
        Self {
            inner: Some(OwnedExchangeLockRelease::new(
                AuthCodeExchangeLockInner::Noop,
            )),
        }
    }

    fn redis(backend: RedisAuthCodeBackend, lock_key: String, lock_token: String) -> Self {
        Self {
            inner: Some(OwnedExchangeLockRelease::new(
                AuthCodeExchangeLockInner::Redis {
                    backend: Box::new(backend),
                    lock_key,
                    lock_token,
                },
            )),
        }
    }

    pub(in crate::authcode) fn release(mut self) {
        self.release_inner();
    }

    pub(in crate::authcode) async fn release_async(mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        if let Err(err) = tokio::task::spawn_blocking(move || inner.run()).await {
            tracing::warn!(
                target: "authcode",
                error = %err,
                "authorization-code exchange lock release worker failed"
            );
        }
    }

    fn release_inner(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.run();
        }
    }
}

impl Drop for AuthCodeExchangeLock {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        release_exchange_lock_in_background(inner);
    }
}

fn release_exchange_lock_inner(
    inner: AuthCodeExchangeLockInner,
) -> Result<(), AuthCodeStorageError> {
    match inner {
        AuthCodeExchangeLockInner::Noop => Ok(()),
        AuthCodeExchangeLockInner::Redis {
            backend,
            lock_key,
            lock_token,
        } => backend.release_exchange_lock(&lock_key, &lock_token),
    }
}

fn release_exchange_lock_in_background(inner: OwnedExchangeLockRelease) {
    match inner.inner.as_ref() {
        Some(AuthCodeExchangeLockInner::Noop) | None => inner.run(),
        Some(AuthCodeExchangeLockInner::Redis { .. }) => {
            let result = std::thread::Builder::new()
                .name("aegaeon-auth-code-lock-release".to_string())
                .spawn(move || inner.run());
            if let Err(err) = result {
                tracing::warn!(
                    target: "authcode",
                    error = %err,
                    "failed to spawn authorization-code exchange lock release worker; relying on Redis lock TTL"
                );
            }
        }
    }
}

pub(super) trait AuthCodeBackend: Send + Sync {
    fn postgres(&self) -> Option<&PostgresAuthCodeBackend> {
        None
    }
    fn redis_commit_context(&self, _code: &str) -> Option<AuthCodeRedisCommitContext> {
        None
    }
    fn acquire_exchange_lock(
        &self,
        _code: &str,
    ) -> Result<AuthCodeExchangeLock, AuthCodeStorageError> {
        Ok(AuthCodeExchangeLock::noop())
    }
    #[cfg(test)]
    fn snapshot(&self) -> Result<AuthCodeSnapshot, AuthCodeStorageError>;
    fn get_code(&self, code: &str) -> Result<Option<AuthorizationCode>, AuthCodeStorageError>;
    fn get_code_for_exchange(
        &self,
        code: &str,
    ) -> Result<Option<StoredAuthorizationCode>, AuthCodeStorageError>;
    fn store_code(&self, code: AuthorizationCode) -> Result<String, StoreCodeError>;
    fn store_code_with_one_time_inputs(
        &self,
        code: AuthorizationCode,
        one_time_inputs: AuthorizationCodeOneTimeInputCommit,
    ) -> Result<String, StoreCodeError> {
        if one_time_inputs.is_empty() {
            self.store_code(code)
        } else {
            Err(StoreCodeError::Storage(
                AuthCodeStorageError::BackendUnavailable(
                    "authorization-code one-time input commit requires Redis-backed stores"
                        .to_string(),
                ),
            ))
        }
    }
    fn use_code(&self, code: &str) -> Result<Option<AuthorizationCode>, AuthCodeStorageError>;
    #[cfg(test)]
    fn use_code_if_payload_matches(
        &self,
        code: &str,
        expected_payload: &str,
    ) -> Result<Option<AuthorizationCode>, AuthCodeStorageError> {
        let Some(current) = self.get_code(code)? else {
            return Ok(None);
        };
        let current_payload = serde_json::to_string(&current)
            .map_err(|err| AuthCodeStorageError::Serialize(err.to_string()))?;
        if current_payload != expected_payload {
            return Err(AuthCodeStorageError::PayloadMismatch);
        }
        self.use_code(code)
    }
    fn cleanup_expired(&self) -> Result<(), AuthCodeStorageError>;
    fn state_count(&self) -> Result<usize, AuthCodeStorageError>;
    fn nonce_count(&self) -> Result<usize, AuthCodeStorageError>;
}

fn remaining_ttl(expires_at: SystemTime) -> Option<Duration> {
    expires_at.duration_since(SystemTime::now()).ok()
}

fn ttl_millis_i64(ttl: Duration) -> Result<i64, AuthCodeStorageError> {
    ttl.as_millis()
        .try_into()
        .map(|ttl_ms: i64| ttl_ms.max(1))
        .map_err(|_| AuthCodeStorageError::RetentionOverflow)
}

fn auth_code_key_digest(value: &str) -> String {
    let mut hasher = aegaeon_crypto::hash::Sha256Hasher::new();
    hasher.update(b"aegaeon:authcode:v3");
    hasher.update(&(value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    #[ignore = "requires isolated Redis; real returned code lock and detached cleanup ownership"]
    async fn redis_organizations_returned_code_lock_retains_completion_owner(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let namespace = crate::config::RuntimeStateNamespace::for_tests(format!(
            "code-lock-owner-{}",
            uuid::Uuid::new_v4()
        ));
        let store = crate::authcode::AuthCodeStore::try_from_shared_store_env_with_ttl(
            std::time::Duration::from_secs(300),
            &namespace,
        )?;
        for mode in 0..3 {
            let owner = crate::organizations::request_work::Admission::isolated_for_test()?;
            let code = uuid::Uuid::new_v4().to_string();
            let lock = owner
                .store_scope(store.acquire_exchange_lock_async(code))
                .await??;
            let mut completing = tokio::spawn(owner.completion_for_test());
            let early =
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut completing).await;
            let premature = early.is_ok();
            match mode {
                0 => lock.release_async().await,
                1 => drop(lock),
                _ => tokio::task::spawn_blocking(move || lock.release()).await?,
            }
            match early {
                Ok(result) => result??,
                Err(_) => {
                    tokio::time::timeout(std::time::Duration::from_secs(8), completing).await???
                }
            }
            assert!(
                !premature,
                "actual acquired code lock must prevent premature completion"
            );
        }
        Ok(())
    }

    use super::*;

    pub(super) fn sample_code(state: Option<&str>, nonce: Option<&str>) -> AuthorizationCode {
        AuthorizationCode::new(AuthorizationCodeInput {
            scope: Some("openid".to_string()),
            state: state.map(str::to_string),
            nonce: nonce.map(str::to_string),
            code_challenge: Some("challenge".to_string()),
            code_challenge_method: Some("S256".to_string()),
            ..AuthorizationCodeInput::new(
                "client".to_string(),
                "user".to_string(),
                Some("https://client.example/cb".to_string()),
            )
        })
    }

    #[test]
    fn auth_code_key_digest_is_length_delimited() {
        assert_ne!(auth_code_key_digest("ab"), auth_code_key_digest("a:b"));
    }

    #[test]
    fn ttl_millis_rejects_unrepresentable_ttl() {
        assert!(matches!(
            ttl_millis_i64(Duration::MAX),
            Err(AuthCodeStorageError::RetentionOverflow)
        ));
    }

    #[test]
    fn in_memory_backend_rejects_authorization_code_collision() {
        let backend = InMemoryAuthCodeBackend::new(Duration::from_secs(60));
        let code = sample_code(None, None);
        let duplicate = code.clone();

        assert!(backend.store_code(code).is_ok());
        assert!(matches!(
            backend.store_code(duplicate),
            Err(StoreCodeError::CodeCollision)
        ));
    }

    #[test]
    fn in_memory_backend_rejects_expired_authorization_code() -> Result<(), String> {
        let backend = InMemoryAuthCodeBackend::new(Duration::from_secs(60));
        let mut code = sample_code(None, None);
        code.expires_at = SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .ok_or_else(|| "expired timestamp should be representable".to_string())?;

        assert!(matches!(
            backend.store_code(code),
            Err(StoreCodeError::Expired)
        ));
        Ok(())
    }

    #[test]
    #[ignore = "requires AEGAEON_TEST_REDIS_URL"]
    fn redis_auth_code_backend_accepts_repeated_rp_values_with_distinct_codes() -> Result<(), String>
    {
        let url = std::env::var("AEGAEON_TEST_REDIS_URL").map_err(|e| e.to_string())?;
        let namespace =
            crate::config::RuntimeStateNamespace::from_environment_id(uuid::Uuid::new_v4());
        let backend = RedisAuthCodeBackend::new(&url, Duration::from_secs(60), &namespace)
            .map_err(|e| e.to_string())?;
        for (state, nonce) in [
            (Some("same state +&値"), None),
            (None, Some("same nonce +&値")),
            (Some("same state +&値"), Some("same nonce +&値")),
        ] {
            let mut codes = Vec::new();
            for client in ["first", "first", "second", "second"] {
                let mut code = sample_code(state, nonce);
                code.client_id = client.to_string();
                let id = backend
                    .store_code(code.clone())
                    .map_err(|e| e.to_string())?;
                assert!(matches!(
                    backend.store_code(code),
                    Err(StoreCodeError::CodeCollision)
                ));
                let stored = backend
                    .get_code(&id)
                    .map_err(|e| e.to_string())?
                    .ok_or("missing code")?;
                assert_eq!(stored.state.as_deref(), state);
                assert_eq!(stored.nonce.as_deref(), nonce);
                assert_eq!(stored.client_id, client);
                assert!(!codes.contains(&id));
                codes.push(id);
            }
            for code in codes {
                assert!(backend
                    .use_code(&code)
                    .map_err(|e| e.to_string())?
                    .is_some());
                assert!(backend
                    .use_code(&code)
                    .map_err(|e| e.to_string())?
                    .is_none());
            }
        }
        assert_eq!(backend.state_count().map_err(|e| e.to_string())?, 1);
        assert_eq!(backend.nonce_count().map_err(|e| e.to_string())?, 1);
        Ok(())
    }
}
