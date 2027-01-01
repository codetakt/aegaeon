#[cfg(test)]
use crate::organizations::request_work::async_store::blocking;
mod inventory;
mod postgres;
pub(in crate::web) use inventory::SessionCursor;
#[cfg(test)]
mod process_local;
#[cfg(test)]
mod redis_backend;
mod redis_state;
mod types;
mod upstream_owner;
pub(in crate::web) use crate::organizations::authentication::UpstreamOwner;

#[cfg(test)]
use process_local::ProcessLocalAuthSessionBackend;
#[cfg(test)]
use redis_backend::{AuthSessionStorageError, RedisAuthSessionBackend};
pub(in crate::web) use types::{
    AuthSession, AuthSessionTimes, AuthenticationOrigin, SessionAuthentication,
    UpstreamLogoutSession,
};

#[cfg(test)]
use crate::config::require_shared_runtime_store_url;
use crate::config::{
    valid_auth_max_sessions, valid_auth_session_ttl_secs, ConfigError, RuntimeStateNamespace,
};
#[cfg(test)]
use crate::config::{
    DEFAULT_AUTH_MAX_SESSIONS, DEFAULT_AUTH_SESSION_TTL_SECS, MAX_AUTH_SESSION_TTL_SECS,
};
use crate::management::types::PolicyDocument;
#[cfg(test)]
use crate::upstream::UpstreamClaimReleasePolicy;
use crate::util;

#[cfg(test)]
const AUTH_SESSION_REDIS_URL_ENV: &str = "AEGAEON_TEST_AUTH_SESSION_REDIS_URL";

#[derive(Clone)]
pub struct AuthSessionStore {
    backend: AuthSessionBackend,
    ttl_secs: u64,
    max_sessions: usize,
}

#[derive(Clone)]
enum AuthSessionBackend {
    #[cfg(test)]
    InMemory(ProcessLocalAuthSessionBackend),
    #[cfg(test)]
    Redis(RedisAuthSessionBackend),
    Postgres(postgres::PostgresAuthSessions),
}

fn now_epoch_secs() -> Result<u64, String> {
    util::now_unix_epoch_secs().map_err(|err| {
        util::log_clock_error("web auth session clock", &err);
        err.to_string()
    })
}

#[cfg(test)]
fn log_auth_session_storage_error(error: &AuthSessionStorageError, operation: &str) {
    tracing::error!(error = %error, operation, "auth session store operation failed");
}

impl AuthSessionStore {
    /// Hold the browser row through a self-service authority decision. Local
    /// credentials or the upstream link are rechecked in this same transaction.
    pub(in crate::web) async fn lock_browser_session(
        &self,
        tx: &mut sqlx::PgTransaction<'_>,
        sid: &str,
    ) -> Result<Option<AuthSession>, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(store) => store.read_session_on(tx, sid, true).await,
            #[cfg(test)]
            _ => Err("durable browser session required".into()),
        }
    }

    pub(in crate::web) fn contact_binding(
        &self,
        pool: &sqlx::PgPool,
        environment: uuid::Uuid,
        generation: uuid::Uuid,
        sid: &str,
        session: &AuthSession,
    ) -> Result<crate::contact_primitives::verification::BrowserBinding, String> {
        let namespace = RuntimeStateNamespace::from_generation(environment, generation)
            .flow_namespace("browser", "session");
        match &self.backend {
            AuthSessionBackend::Postgres(store) => {
                store.contact_binding(pool, &namespace, sid, session)
            }
            #[cfg(test)]
            _ => Err("contact verification requires PostgreSQL sessions".into()),
        }
    }

    #[cfg(test)]
    pub(in crate::web) fn postgres_for_contact_tests(
        pool: sqlx::PgPool,
        namespace: &RuntimeStateNamespace,
    ) -> Self {
        Self {
            backend: AuthSessionBackend::Postgres(postgres::PostgresAuthSessions::new(
                pool,
                namespace.flow_namespace("browser", "session"),
                aegaeon_crypto::rand::random_array(),
            )),
            ttl_secs: 3600,
            max_sessions: 32,
        }
    }

    pub fn from_postgres(
        policy: &PolicyDocument,
        pool: sqlx::PgPool,
        namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        let ttl_secs = u64::from(policy.auth_session_ttl_seconds);
        let max_sessions = usize::try_from(policy.auth_max_sessions)
            .ok()
            .filter(|value| valid_auth_max_sessions(*value));
        let Some(max_sessions) = max_sessions.filter(|_| valid_auth_session_ttl_secs(ttl_secs))
        else {
            return Err(ConfigError::InvalidValue {
                key: "browser session policy".into(),
                value: "[database]".into(),
                reason: "invalid session lifetime or capacity".into(),
            });
        };
        let key = crate::key_encryption::load_key_encryption_key().map_err(|_| {
            ConfigError::InvalidValue {
                key: crate::key_encryption::KEY_ENCRYPTION_KEY_ENV.into(),
                value: "[redacted]".into(),
                reason: "browser session envelope key unavailable".into(),
            }
        })?;
        Ok(Self {
            backend: AuthSessionBackend::Postgres(postgres::PostgresAuthSessions::new(
                pool,
                namespace.flow_namespace("browser", "session"),
                key,
            )),
            ttl_secs,
            max_sessions,
        })
    }

    #[cfg(test)]
    pub fn try_from_management_policy(
        policy: &PolicyDocument,
        runtime_state_namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        let max_sessions = usize::try_from(policy.auth_max_sessions).map_err(|_| {
            ConfigError::InvalidNumberRange {
                key: "auth_max_sessions".to_string(),
                value: policy.auth_max_sessions.to_string(),
                expectation: "a value in 1..=1000000 sessions".to_string(),
            }
        })?;
        Self::try_with_policy_limits(
            u64::from(policy.auth_session_ttl_seconds),
            max_sessions,
            runtime_state_namespace,
        )
    }

    #[cfg(test)]
    fn try_with_policy_limits(
        ttl_secs: u64,
        max_sessions: usize,
        runtime_state_namespace: &RuntimeStateNamespace,
    ) -> Result<Self, ConfigError> {
        if !valid_auth_session_ttl_secs(ttl_secs) {
            return Err(ConfigError::InvalidNumberRange {
                key: "auth_session_ttl_seconds".to_string(),
                value: ttl_secs.to_string(),
                expectation: "a value in 1..=86400 seconds".to_string(),
            });
        }
        if !valid_auth_max_sessions(max_sessions) {
            return Err(ConfigError::InvalidNumberRange {
                key: "auth_max_sessions".to_string(),
                value: max_sessions.to_string(),
                expectation: "a value in 1..=1000000 sessions".to_string(),
            });
        }
        let url = require_shared_runtime_store_url(
            "browser auth-session store",
            AUTH_SESSION_REDIS_URL_ENV,
        )?;
        let backend =
            RedisAuthSessionBackend::new(url.as_str(), runtime_state_namespace).map_err(|err| {
                ConfigError::InvalidValue {
                    key: url.env_key().to_string(),
                    value: "[redacted]".to_string(),
                    reason: err.to_string(),
                }
            })?;
        tracing::info!("auth session store backend: redis");
        Ok(Self {
            backend: AuthSessionBackend::Redis(backend),
            ttl_secs: ttl_secs.clamp(1, MAX_AUTH_SESSION_TTL_SECS),
            max_sessions: max_sessions.max(1),
        })
    }

    #[cfg(test)]
    fn new_process_local_with_limits(ttl_secs: u64, max_sessions: usize) -> Self {
        Self {
            backend: AuthSessionBackend::InMemory(ProcessLocalAuthSessionBackend::new()),
            ttl_secs: ttl_secs.clamp(1, MAX_AUTH_SESSION_TTL_SECS),
            max_sessions: max_sessions.max(1),
        }
    }

    /// Create a process-local browser auth-session store for tests.
    ///
    /// Production code should use [`Self::from_postgres`] so management policy and
    /// shared runtime state are required.
    #[doc(hidden)]
    #[cfg(test)]
    #[must_use]
    pub fn new_process_local_for_tests() -> Self {
        Self::new_process_local_with_limits(
            DEFAULT_AUTH_SESSION_TTL_SECS,
            DEFAULT_AUTH_MAX_SESSIONS,
        )
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn new_process_local_with_limits_for_tests(
        ttl_secs: u64,
        max_sessions: usize,
    ) -> Self {
        Self::new_process_local_with_limits(ttl_secs, max_sessions)
    }

    #[cfg(test)]
    pub(crate) fn redis_for_tests(
        url: &str,
        namespace: &RuntimeStateNamespace,
    ) -> Result<Self, String> {
        Ok(Self {
            backend: AuthSessionBackend::Redis(
                RedisAuthSessionBackend::new(url, namespace).map_err(|error| error.to_string())?,
            ),
            ttl_secs: DEFAULT_AUTH_SESSION_TTL_SECS,
            max_sessions: DEFAULT_AUTH_MAX_SESSIONS,
        })
    }

    #[must_use]
    pub(super) fn cookie_ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    #[cfg(test)]
    pub(super) fn try_get(&self, sid: &str) -> Result<Option<AuthSession>, String> {
        let now = now_epoch_secs()?;
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend.get(sid, now),
            AuthSessionBackend::Redis(backend) => backend.get(sid, now).map_err(|err| {
                let message = err.to_string();
                log_auth_session_storage_error(&err, "get");
                message
            }),
        }
    }

    pub(super) async fn try_get_async(&self, sid: String) -> Result<Option<AuthSession>, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend.get(&sid).await,
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_get(&sid))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    /// Receipt binding only: this metadata cannot establish live authority.
    /// Factor/cutoff checks remain mandatory before any authorization decision.
    pub(super) async fn try_reauthentication_binding(
        &self,
        sid: String,
    ) -> Result<Option<serde_json::Value>, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend.reauthentication_binding(&sid).await,
            #[cfg(test)]
            _ => Ok(self.try_get_async(sid.clone()).await?.map(|session| {
                super::authorize_reauthentication::session_snapshot(&sid, &session)
            })),
        }
    }

    #[cfg(test)]
    pub(super) fn try_create(
        &self,
        user_id: &str,
        times: AuthSessionTimes,
        acr: Option<String>,
        claim_release_policy: Option<UpstreamClaimReleasePolicy>,
        upstream_logout: Option<UpstreamLogoutSession>,
    ) -> Result<Option<String>, String> {
        self.try_create_bound(
            user_id,
            times,
            SessionAuthentication {
                origin: AuthenticationOrigin::Local,
                local: None,
                acr,
                amr: None,
                claim_release_policy,
                upstream_logout,
                upstream_owner: None,
                original: None,
            },
        )
    }

    #[cfg(test)]
    pub(super) fn try_create_bound(
        &self,
        user_id: &str,
        times: AuthSessionTimes,
        authentication: SessionAuthentication,
    ) -> Result<Option<String>, String> {
        let Some(session) = self.prepare(user_id, times, authentication)? else {
            return Ok(None);
        };
        let sid = uuid::Builder::from_random_bytes(aegaeon_crypto::rand::random_array())
            .into_uuid()
            .to_string();
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend
                .create(
                    &sid,
                    session,
                    times.created_at_epoch_secs,
                    self.max_sessions,
                )
                .map(|()| Some(sid)),
            AuthSessionBackend::Redis(backend) => backend
                .create(
                    &sid,
                    &session,
                    times.created_at_epoch_secs,
                    self.max_sessions,
                )
                .map(|()| Some(sid.clone()))
                .map_err(|err| {
                    let message = err.to_string();
                    log_auth_session_storage_error(&err, "create");
                    message
                }),
        }
    }

    fn prepare(
        &self,
        user_id: &str,
        times: AuthSessionTimes,
        authentication: SessionAuthentication,
    ) -> Result<Option<AuthSession>, String> {
        self.prepare_with_mode(user_id, times, authentication, cfg!(not(test)))
    }

    pub(super) fn prepare_with_mode(
        &self,
        user_id: &str,
        times: AuthSessionTimes,
        authentication: SessionAuthentication,
        strict_unbound: bool,
    ) -> Result<Option<AuthSession>, String> {
        if authentication.upstream_owner.as_ref().is_some_and(|owner| {
            authentication.original.is_some()
                || authentication.local.is_some()
                || !owner.matches_session(Some(authentication.origin), user_id)
        }) {
            return Ok(None);
        }
        if strict_unbound
            && authentication.origin == AuthenticationOrigin::Local
            && authentication.local.is_none()
        {
            return Err("missing local authentication binding".into());
        }
        if authentication.local.as_ref().is_some_and(|local| {
            authentication.origin != AuthenticationOrigin::Local
                || authentication.original.is_some()
                || authentication.upstream_logout.is_some()
                || authentication.claim_release_policy.is_some()
                || !local.matches_subject(user_id)
        }) {
            return Err("invalid local authentication binding".into());
        }
        if authentication.original.as_ref().is_some_and(|e| {
            !i64::try_from(times.auth_time_epoch_secs)
                .ok()
                .zip(i64::try_from(times.created_at_epoch_secs).ok())
                .is_some_and(|(auth_time, created_at)| {
                    e.matches_session(user_id, auth_time, created_at)
                })
        }) {
            return Err("invalid original authentication binding".into());
        }
        let amr = match (
            &authentication.local,
            &authentication.original,
            authentication.amr,
        ) {
            (Some(local), _, None) => Some(local.amr_strings()),
            (Some(local), _, Some(amr)) if amr == local.amr_strings() => Some(amr),
            (Some(_), _, Some(_)) => return Err("invalid local authentication amr".into()),
            (None, Some(orig), None) => orig.amr.clone(),
            (None, Some(orig), Some(amr)) if orig.amr.as_ref() == Some(&amr) => Some(amr),
            (None, Some(_), Some(_)) => return Err("invalid original authentication amr".into()),
            (None, None, amr) => amr,
        };
        let Some(expires_at_epoch_secs) = times.created_at_epoch_secs.checked_add(self.ttl_secs)
        else {
            return Ok(None);
        };
        Ok(Some(AuthSession {
            origin: Some(authentication.origin),
            user_id: user_id.to_string(),
            created_at_epoch_secs: times.created_at_epoch_secs,
            auth_time_epoch_secs: times.auth_time_epoch_secs,
            expires_at_epoch_secs,
            acr: authentication.acr,
            amr,
            claim_release_policy: authentication.claim_release_policy,
            upstream_logout: authentication.upstream_logout,
            upstream_owner: authentication.upstream_owner,
            original_authentication: authentication.original,
            local_authentication: authentication.local,
        }))
    }

    pub(super) async fn try_create_bound_async(
        &self,
        user_id: String,
        times: AuthSessionTimes,
        authentication: SessionAuthentication,
    ) -> Result<Option<String>, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => {
                let Some(session) = self.prepare(&user_id, times, authentication)? else {
                    return Ok(None);
                };
                let sid = uuid::Builder::from_random_bytes(aegaeon_crypto::rand::random_array())
                    .into_uuid()
                    .to_string();
                backend.create(&sid, &session, self.max_sessions).await?;
                Ok(Some(sid))
            }
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_create_bound(&user_id, times, authentication))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn try_create_async(
        &self,
        user_id: String,
        times: AuthSessionTimes,
        acr: Option<String>,
        claim_release_policy: Option<UpstreamClaimReleasePolicy>,
        upstream_logout: Option<UpstreamLogoutSession>,
    ) -> Result<Option<String>, String> {
        self.try_create_bound_async(
            user_id,
            times,
            SessionAuthentication {
                origin: AuthenticationOrigin::Local,
                local: None,
                acr,
                amr: None,
                claim_release_policy,
                upstream_logout,
                upstream_owner: None,
                original: None,
            },
        )
        .await
    }

    #[cfg(test)]
    pub(super) fn create(
        &self,
        user_id: &str,
        times: AuthSessionTimes,
        acr: Option<String>,
        claim_release_policy: Option<UpstreamClaimReleasePolicy>,
        upstream_logout: Option<UpstreamLogoutSession>,
    ) -> Option<String> {
        self.try_create(user_id, times, acr, claim_release_policy, upstream_logout)
            .unwrap_or_else(|err| {
                tracing::error!(error = %err, "auth session store operation failed");
                None
            })
    }

    #[cfg(test)]
    pub(super) fn try_delete(&self, sid: &str) -> Result<bool, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend.delete_sid(sid),
            AuthSessionBackend::Redis(backend) => backend.delete_sid(sid).map_err(|err| {
                let message = err.to_string();
                log_auth_session_storage_error(&err, "delete");
                message
            }),
        }
    }

    pub(super) async fn try_delete_async(&self, sid: String) -> Result<bool, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend
                .delete(Some(&sid), None)
                .await
                .map(|count| count == 1),
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_delete(&sid))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    #[cfg(test)]
    pub(super) fn try_delete_for_user(&self, user_id: &str) -> Result<usize, String> {
        let now = now_epoch_secs()?;
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend.delete_for_user(user_id, now),
            AuthSessionBackend::Redis(backend) => {
                backend.delete_for_user(user_id, now).map_err(|err| {
                    let message = err.to_string();
                    log_auth_session_storage_error(&err, "delete_for_user");
                    message
                })
            }
        }
    }

    pub(super) async fn try_delete_for_user_async(&self, user_id: String) -> Result<usize, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend.delete(None, Some(&user_id)).await,
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_delete_for_user(&user_id))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    #[cfg(test)]
    pub(super) fn try_list_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<(String, AuthSession)>, String> {
        let now = now_epoch_secs()?;
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend.list_for_user(user_id, now),
            AuthSessionBackend::Redis(backend) => {
                backend.list_for_user(user_id, now).map_err(|err| {
                    let message = err.to_string();
                    log_auth_session_storage_error(&err, "list_for_user");
                    message
                })
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn try_list_for_user_async(
        &self,
        user_id: String,
    ) -> Result<Vec<(String, AuthSession)>, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend.list(&user_id).await,
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_list_for_user(&user_id))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    #[cfg(test)]
    pub(super) fn try_delete_for_user_session(
        &self,
        user_id: &str,
        sid: &str,
    ) -> Result<bool, String> {
        let now = now_epoch_secs()?;
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => {
                backend.delete_for_user_session(user_id, sid, now)
            }
            AuthSessionBackend::Redis(backend) => backend
                .delete_for_user_session(user_id, sid, now)
                .map_err(|err| {
                    let message = err.to_string();
                    log_auth_session_storage_error(&err, "delete_for_user_session");
                    message
                }),
        }
    }

    pub(super) async fn try_delete_for_user_session_async(
        &self,
        user_id: String,
        sid: String,
    ) -> Result<bool, String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend
                .delete(Some(&sid), Some(&user_id))
                .await
                .map(|count| count == 1),
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_delete_for_user_session(&user_id, &sid))
                    .await
                    .map_err(|err| format!("auth session store worker failed: {err}"))?
            }
        }
    }

    #[cfg(test)]
    pub fn try_cleanup_expired(&self) -> Result<usize, String> {
        let now = now_epoch_secs()?;
        match &self.backend {
            AuthSessionBackend::Postgres(_) => {
                Err("PostgreSQL browser sessions require async access".into())
            }
            #[cfg(test)]
            AuthSessionBackend::InMemory(backend) => backend.cleanup_expired(now),
            AuthSessionBackend::Redis(backend) => {
                backend.cleanup_expired(now).map_err(|err| err.to_string())
            }
        }
    }

    pub async fn cleanup_async(&self) -> Result<(), String> {
        match &self.backend {
            AuthSessionBackend::Postgres(backend) => backend.cleanup().await,
            #[cfg(test)]
            _ => {
                let store = self.clone();
                blocking(move || store.try_cleanup_expired().map(|_| ()))
                    .await
                    .map_err(|_| "browser session cleanup worker unavailable")?
            }
        }
    }

    #[cfg(test)]
    pub fn cleanup_expired(&self) -> usize {
        self.try_cleanup_expired()
            .expect("test auth session cleanup should succeed")
    }
}

#[cfg(test)]
mod tests;
