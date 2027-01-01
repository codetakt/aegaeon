use super::{log_device_code_storage_error, DeviceCodeStore, DeviceCodeStoreBackend};
use crate::authcode::token::AccessTokenAudiencePolicy;
use crate::device_authz::codes::{hash_device_code, normalize_user_code};
use crate::device_authz::redis_backend::now_unix_millis;
use crate::device_authz::{DevicePollResult, DeviceUserCodeLookup};
use crate::organizations::request_work::async_store::blocking;

impl DeviceCodeStore {
    pub(crate) async fn prepare_token_grant_async(
        &self,
        device_code: String,
        client_id: String,
        environment_id: Option<String>,
        requested_resource: Option<String>,
        audience_policy: AccessTokenAudiencePolicy,
    ) -> Result<
        (
            DevicePollResult,
            Option<crate::device_authz::PostgresDeviceGrantCommit>,
        ),
        String,
    > {
        if let DeviceCodeStoreBackend::Postgres(backend) = &self.backend {
            return backend
                .poll(crate::device_authz::postgres::PollRequest {
                    device: &device_code,
                    client: &client_id,
                    environment: environment_id.as_deref(),
                    resource: requested_resource.as_deref(),
                    policy: Some(&audience_policy),
                    consume: false,
                })
                .await;
        }
        self.try_poll_for_token_async(
            device_code,
            client_id,
            environment_id,
            requested_resource,
            audience_policy,
        )
        .await
        .map(|r| (r, None))
    }

    /// Poll for device code status, reporting backend failures.
    ///
    /// Enforces rate limiting (DA-1) and single-use semantics (DA-5).
    /// The `environment_id` parameter enforces DA-7 (environment scoping).
    /// The `requested_resource` parameter enforces RFC 8707 binding to the
    /// resource value captured on the device authorization request.
    /// Token redemption uses `try_poll_for_token` to also admit the issuer's
    /// resource default before consuming an approved code.
    pub fn try_poll(
        &self,
        device_code: &str,
        client_id: &str,
        environment_id: Option<&str>,
        requested_resource: Option<&str>,
    ) -> Result<DevicePollResult, String> {
        self.poll(
            device_code,
            client_id,
            environment_id,
            requested_resource,
            None,
        )
    }

    /// Admit the token audience before consuming an approved device code.
    pub(crate) fn try_poll_for_token(
        &self,
        device_code: &str,
        client_id: &str,
        environment_id: Option<&str>,
        requested_resource: Option<&str>,
        audience_policy: &AccessTokenAudiencePolicy,
    ) -> Result<DevicePollResult, String> {
        self.poll(
            device_code,
            client_id,
            environment_id,
            requested_resource,
            Some(audience_policy),
        )
    }

    fn poll(
        &self,
        device_code: &str,
        client_id: &str,
        environment_id: Option<&str>,
        requested_resource: Option<&str>,
        audience_policy: Option<&AccessTokenAudiencePolicy>,
    ) -> Result<DevicePollResult, String> {
        let hash = hash_device_code(device_code);
        match &self.backend {
            DeviceCodeStoreBackend::Postgres(_) => {
                Err("native asynchronous PostgreSQL device operation required".into())
            }
            #[cfg(test)]
            DeviceCodeStoreBackend::InMemory(backend) => Ok(backend.poll(
                &hash,
                client_id,
                environment_id,
                requested_resource,
                audience_policy,
            )),
            DeviceCodeStoreBackend::Redis(backend) => backend
                .poll(
                    &hash,
                    client_id,
                    environment_id,
                    requested_resource,
                    audience_policy,
                    now_unix_millis(),
                )
                .map_err(|err| {
                    let message = err.to_string();
                    log_device_code_storage_error(&err, "poll");
                    message
                }),
        }
    }

    pub(crate) async fn try_poll_for_token_async(
        &self,
        device_code: String,
        client_id: String,
        environment_id: Option<String>,
        requested_resource: Option<String>,
        audience_policy: AccessTokenAudiencePolicy,
    ) -> Result<DevicePollResult, String> {
        if matches!(&self.backend, DeviceCodeStoreBackend::Postgres(_)) {
            return Err("device token publication requires an atomic grant commit".into());
        }
        let store = self.clone();
        blocking(move || {
            store.try_poll_for_token(
                &device_code,
                &client_id,
                environment_id.as_deref(),
                requested_resource.as_deref(),
                &audience_policy,
            )
        })
        .await
        .map_err(|err| format!("device code store worker failed: {err}"))?
    }

    /// Poll for device code status on the blocking worker pool.
    pub async fn try_poll_async(
        &self,
        device_code: String,
        client_id: String,
        environment_id: Option<String>,
        requested_resource: Option<String>,
    ) -> Result<DevicePollResult, String> {
        if let DeviceCodeStoreBackend::Postgres(backend) = &self.backend {
            return backend
                .poll(crate::device_authz::postgres::PollRequest {
                    device: &device_code,
                    client: &client_id,
                    environment: environment_id.as_deref(),
                    resource: requested_resource.as_deref(),
                    policy: None,
                    consume: true,
                })
                .await
                .map(|r| r.0);
        }
        let store = self.clone();
        blocking(move || {
            store.try_poll(
                &device_code,
                &client_id,
                environment_id.as_deref(),
                requested_resource.as_deref(),
            )
        })
        .await
        .map_err(|err| format!("device code store worker failed: {err}"))?
    }

    /// Approve a device authorization by user code, reporting backend failures.
    pub fn try_approve(&self, user_code: &str, user_id: &str) -> Result<bool, String> {
        let normalized = normalize_user_code(user_code);
        match &self.backend {
            DeviceCodeStoreBackend::Postgres(_) => {
                Err("native asynchronous PostgreSQL device operation required".into())
            }
            #[cfg(test)]
            DeviceCodeStoreBackend::InMemory(backend) => backend.approve(&normalized, user_id),
            DeviceCodeStoreBackend::Redis(backend) => backend
                .approve(&normalized, user_id, now_unix_millis())
                .map_err(|err| {
                    let message = err.to_string();
                    log_device_code_storage_error(&err, "approve");
                    message
                }),
        }
    }

    /// Approve without verified claims. Local grants require a verified
    /// authentication time and must use [Self::try_approve_session_async].
    pub async fn try_approve_async(
        &self,
        user_code: String,
        user_id: String,
        local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    ) -> Result<bool, String> {
        self.try_approve_session_async(user_code, user_id, local_authentication, None, None, None)
            .await
    }

    /// Approve with claims from a verified authentication event. Never
    /// substitute session creation time or a default ACR for upstream claims.
    /// PostgreSQL rechecks local credentials against the active configuration.
    pub async fn try_approve_session_async(
        &self,
        user_code: String,
        user_id: String,
        local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
        auth_time_epoch_secs: Option<i64>,
        acr: Option<String>,
        amr: Option<Vec<String>>,
    ) -> Result<bool, String> {
        self.try_approve_with_policy_async(
            user_code,
            user_id,
            local_authentication,
            crate::device_authz::DeviceAuthentication {
                auth_time_epoch_secs,
                acr,
                amr,
            },
            None,
        )
        .await
    }

    pub(crate) async fn try_approve_with_policy_async(
        &self,
        user_code: String,
        user_id: String,
        local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
        authentication: crate::device_authz::DeviceAuthentication,
        runtime: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
    ) -> Result<bool, String> {
        if let DeviceCodeStoreBackend::Postgres(backend) = &self.backend {
            return backend
                .decide(
                    &user_code,
                    Some(&user_id),
                    local_authentication,
                    authentication,
                    runtime,
                )
                .await;
        }
        if local_authentication.is_some() {
            return Err("local credential approval requires the PostgreSQL grant store".into());
        }
        let store = self.clone();
        blocking(move || {
            if let DeviceCodeStoreBackend::Redis(backend) = &store.backend {
                backend
                    .approve_with_authentication(
                        &normalize_user_code(&user_code),
                        &user_id,
                        now_unix_millis(),
                        &authentication,
                    )
                    .map_err(|err| err.to_string())
            } else {
                store.try_approve(&user_code, &user_id)
            }
        })
        .await
        .map_err(|err| format!("device code store worker failed: {err}"))?
    }

    /// Deny a device authorization by user code, reporting backend failures.
    pub fn try_deny(&self, user_code: &str) -> Result<bool, String> {
        let normalized = normalize_user_code(user_code);
        match &self.backend {
            DeviceCodeStoreBackend::Postgres(_) => {
                Err("native asynchronous PostgreSQL device operation required".into())
            }
            #[cfg(test)]
            DeviceCodeStoreBackend::InMemory(backend) => backend.deny(&normalized),
            DeviceCodeStoreBackend::Redis(backend) => {
                backend.deny(&normalized, now_unix_millis()).map_err(|err| {
                    let message = err.to_string();
                    log_device_code_storage_error(&err, "deny");
                    message
                })
            }
        }
    }

    /// Deny a device authorization by user code on the blocking worker pool.
    pub async fn try_deny_async(&self, user_code: String) -> Result<bool, String> {
        if let DeviceCodeStoreBackend::Postgres(backend) = &self.backend {
            return backend
                .decide(&user_code, None, None, Default::default(), None)
                .await;
        }
        let store = self.clone();
        blocking(move || store.try_deny(&user_code))
            .await
            .map_err(|err| format!("device code store worker failed: {err}"))?
    }

    /// Look up a pending device authorization by user code, reporting backend failures.
    pub fn try_lookup_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceUserCodeLookup>, String> {
        let normalized = normalize_user_code(user_code);
        match &self.backend {
            DeviceCodeStoreBackend::Postgres(_) => {
                Err("native asynchronous PostgreSQL device operation required".into())
            }
            #[cfg(test)]
            DeviceCodeStoreBackend::InMemory(backend) => backend.lookup_by_user_code(&normalized),
            DeviceCodeStoreBackend::Redis(backend) => {
                match backend.lookup_by_user_code(&normalized, now_unix_millis()) {
                    Ok(result) => Ok(result),
                    Err(err) => {
                        let message = err.to_string();
                        log_device_code_storage_error(&err, "lookup_by_user_code");
                        Err(message)
                    }
                }
            }
        }
    }

    /// Look up a pending device authorization by user code on the blocking worker pool.
    pub async fn try_lookup_by_user_code_async(
        &self,
        user_code: String,
    ) -> Result<Option<DeviceUserCodeLookup>, String> {
        if let DeviceCodeStoreBackend::Postgres(backend) = &self.backend {
            return backend.lookup(&user_code).await;
        }
        let store = self.clone();
        blocking(move || store.try_lookup_by_user_code(&user_code))
            .await
            .map_err(|err| format!("device code store worker failed: {err}"))?
    }
}
