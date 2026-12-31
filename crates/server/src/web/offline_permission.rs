//! Live issuer checks for credentials from the managed offline-consent profile
//! and local credential authorities across all grant/session storage backends.
use super::{token_error_response, AppState};
use crate::{
    application_authorization::store::PublicationGuard,
    local_credentials::LocalCredentialAuthority, offline_consent::Dependency,
};
use axum::{http::StatusCode, response::Response};

/// Authentication evidence saved with the credential, never inferred from current policy.
#[derive(Clone, Copy)]
pub(super) struct LocalAuthentication<'a> {
    pub authority: Option<&'a LocalCredentialAuthority>,
    pub authenticated_at: Option<i64>,
    pub acr: Option<&'a str>,
}

impl LocalAuthentication<'_> {
    fn bound_to(&self, state: &AppState) -> bool {
        self.authority.is_none_or(|authority| {
            self.authenticated_at.is_some_and(|time| time >= 0)
                && authority.environment_id() == state.environment_id
                && authority.issuer() == state.issuer.as_str()
                && authority.session_satisfies_policy(
                    &state.cfg.effective_local_auth_policy(),
                    self.acr,
                    None,
                )
        })
    }
}

pub(super) async fn hold(
    state: &AppState,
    dep: Option<&Dependency>,
    local: LocalAuthentication<'_>,
    client: &str,
    subject: &str,
    guard: &mut Option<PublicationGuard>,
) -> Result<(), Response> {
    if dep.is_none() && local.authority.is_none() {
        return Ok(());
    }
    let unavailable = |_| {
        token_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            None,
        )
    };
    if guard.is_none() {
        *guard = Some(
            PublicationGuard::for_environment(&state.db_pool, state.environment_id)
                .await
                .map_err(unavailable)?,
        );
    }
    let Some(active_guard) = guard.as_mut() else {
        return Err(token_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            None,
        ));
    };
    if let Some(authority) = local.authority {
        let policy = state.cfg.effective_local_auth_policy();
        if !local.bound_to(state)
            || !Box::pin(active_guard.local_current(
                authority,
                subject,
                &policy,
                local.authenticated_at,
            ))
            .await
            .map_err(unavailable)?
        {
            return Err(token_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                None,
            ));
        }
    }
    if let Some(dep) = dep {
        let policy = state.cfg.effective_local_auth_policy();
        if !active_guard
            .offline_current(dep, client, subject, &policy)
            .await
            .map_err(unavailable)?
        {
            return Err(token_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                None,
            ));
        }
    }
    Ok(())
}

pub(super) async fn token_publication(
    state: &AppState,
    store: &crate::authcode::TokenStore,
    dep: Option<&Dependency>,
    local: LocalAuthentication<'_>,
    client: &str,
    subject: &str,
    guard: &mut Option<PublicationGuard>,
) -> Result<(), Response> {
    if dep.is_none() && local.authority.is_none() {
        return Ok(());
    }
    if store.is_postgres() {
        if let Some(dep) = dep {
            if dep.authority.environment_id != state.environment_id {
                return Err(token_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    None,
                ));
            }
        }
        if local.authority.is_some() && guard.is_some() {
            // Reuse the caller's transaction even with a single-connection pool.
            Box::pin(hold(state, None, local, client, subject, guard)).await?;
        } else if local.authority.is_some() {
            let mut preflight = None;
            Box::pin(hold(state, None, local, client, subject, &mut preflight)).await?;
            // This guard belongs only to local preflight. The native writer repeats
            // the factor and authentication-time checks in its own transaction.
            if let Some(preflight) = preflight {
                preflight.rollback().await.map_err(|_| {
                    token_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        None,
                    )
                })?;
            }
        }
        // Only an offline dependency makes the native writer recheck the caller's
        // application projection. Otherwise its lock must survive token publication.
        if dep.is_some() {
            if let Some(preflight) = guard.take() {
                preflight.rollback().await.map_err(|_| {
                    token_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        None,
                    )
                })?;
            }
        }
        return Ok(());
    }
    Box::pin(hold(state, dep, local, client, subject, guard)).await
}

/// Confirm that the database transaction still owns its locks after external
/// publication and before a code or token is handed to the caller.
pub(super) async fn finish_publication(guard: Option<PublicationGuard>) -> Result<(), Response> {
    if let Some(guard) = guard {
        guard.commit().await.map_err(|_| {
            token_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            )
        })?;
    }
    Ok(())
}

pub(crate) struct OfflineBrowser<'a>(pub(in crate::web) &'a AppState);

impl OfflineBrowser<'_> {
    pub(crate) fn effective_local_auth_policy(
        &self,
    ) -> aegaeon_pure::local_auth::policy::LocalAuthPolicy {
        self.0.cfg.effective_local_auth_policy()
    }

    pub(crate) async fn permits(
        &self,
        tx: &mut sqlx::PgTransaction<'_>,
        dep: &Dependency,
        sid: Option<&str>,
        client: &str,
        subject: &str,
    ) -> Result<bool, StatusCode> {
        let Some(sid) = sid else { return Ok(false) };
        let policy = self.effective_local_auth_policy();
        if !dep
            .live_with_policy(tx, self.0.environment_id, client, subject, &policy)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        {
            return Ok(false);
        }
        match super::saved_permissions::browser_owner(self.0, tx, sid).await {
            Ok(owner) => Ok(owner == dep.authority.end_user_id),
            Err(status) if status.is_client_error() => Ok(false),
            Err(status) => Err(status),
        }
    }
}

/// Keep the authoritative browser session, local factor rows, policy, and saved approval
/// locked through non-PostgreSQL code publication.
pub(super) async fn browser_publication(
    state: &AppState,
    dependency: Option<&Dependency>,
    local: LocalAuthentication<'_>,
    sid: Option<&str>,
    client: &str,
    subject: &str,
) -> Result<Option<PublicationGuard>, StatusCode> {
    if dependency.is_none() && local.authority.is_none() {
        return Ok(None);
    }
    if state.tokens.issuer.code_store.is_postgres() {
        return Ok(None);
    }
    let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
    let mut guard = PublicationGuard::for_environment(&state.db_pool, state.environment_id)
        .await
        .map_err(unavailable)?;
    if let Some(authority) = local.authority {
        let policy = state.cfg.effective_local_auth_policy();
        if !local.bound_to(state)
            || !Box::pin(guard.local_current(authority, subject, &policy, local.authenticated_at))
                .await
                .map_err(unavailable)?
        {
            let _ = guard.rollback().await;
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    if let Some(dep) = dependency {
        if !guard
            .offline_browser(OfflineBrowser(state), dep, sid, client, subject)
            .await?
        {
            let _ = guard.rollback().await;
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(Some(guard))
}

pub(super) async fn current(
    state: &AppState,
    metadata: &crate::authcode::types::BearerTokenMeta,
) -> Result<bool, Response> {
    let dep = metadata.offline_dependency.as_deref();
    let local = metadata.local_authentication.as_ref();
    if dep.is_none() && local.is_none() {
        return Ok(true);
    }
    if let Some(dep) = dep {
        if !matches!(&metadata.sender_binding,Some(crate::authcode::types::SenderBinding::DPoP{jkt}) if jkt==dep.sender.as_str())
        {
            return Ok(false);
        }
    }
    let mut guard = None;
    match Box::pin(hold(
        state,
        dep,
        LocalAuthentication {
            authority: local,
            authenticated_at: metadata.auth_time_epoch_secs,
            acr: metadata.acr.as_deref(),
        },
        &metadata.client_id,
        &metadata.user_id,
        &mut guard,
    ))
    .await
    {
        Ok(()) => {
            if let Some(guard) = guard {
                guard.rollback().await.map_err(|_| {
                    token_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        None,
                    )
                })?;
            }
            Ok(true)
        }
        Err(response) if response.status().is_client_error() => {
            if let Some(guard) = guard {
                let _ = guard.rollback().await;
            }
            Ok(false)
        }
        Err(response) => {
            if let Some(guard) = guard {
                let _ = guard.rollback().await;
            }
            Err(response)
        }
    }
}
