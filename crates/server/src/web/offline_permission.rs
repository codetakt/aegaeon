//! Live issuer checks for credentials from the managed offline-consent profile.
use super::{token_error_response, AppState};
use crate::{application_authorization::store::PublicationGuard, offline_consent::Dependency};
use axum::{http::StatusCode, response::Response};

pub(super) async fn hold(
    state: &AppState,
    dep: Option<&Dependency>,
    client: &str,
    subject: &str,
    guard: &mut Option<PublicationGuard>,
) -> Result<(), Response> {
    let Some(dep) = dep else { return Ok(()) };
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
    let Some(guard) = guard.as_mut() else {
        return Err(token_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            None,
        ));
    };
    if guard
        .offline_current(dep, client, subject)
        .await
        .map_err(unavailable)?
    {
        Ok(())
    } else {
        Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            None,
        ))
    }
}

pub(super) async fn token_publication(
    state: &AppState,
    store: &crate::authcode::TokenStore,
    dep: Option<&Dependency>,
    client: &str,
    subject: &str,
    guard: &mut Option<PublicationGuard>,
) -> Result<(), Response> {
    let Some(dep) = dep else { return Ok(()) };
    if store.is_postgres() {
        if dep.authority.environment_id != state.environment_id {
            return Err(token_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                None,
            ));
        }
        // The native writer reacquires the projection and consent locks together.
        // Its earlier lookups must be able to use this connection, too.
        if let Some(preflight) = guard.take() {
            preflight.rollback().await.map_err(|_| {
                token_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    None,
                )
            })?;
        }
        return Ok(());
    }
    hold(state, Some(dep), client, subject, guard).await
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
    pub(crate) async fn permits(
        &self,
        tx: &mut sqlx::PgTransaction<'_>,
        dep: &Dependency,
        sid: Option<&str>,
        client: &str,
        subject: &str,
    ) -> Result<bool, StatusCode> {
        let Some(sid) = sid else { return Ok(false) };
        if !dep
            .live(tx, self.0.environment_id, client, subject)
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

/// Keep the authoritative browser session, policy and saved approval locked through
/// code publication. Recheck session time after any wait for an approval lock.
pub(super) async fn browser_publication(
    state: &AppState,
    dependency: Option<&Dependency>,
    sid: Option<&str>,
    client: &str,
    subject: &str,
) -> Result<Option<PublicationGuard>, StatusCode> {
    let Some(dep) = dependency else {
        return Ok(None);
    };
    if state.tokens.issuer.code_store.is_postgres() {
        return Ok(None);
    }
    let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
    let mut guard = PublicationGuard::for_environment(&state.db_pool, state.environment_id)
        .await
        .map_err(unavailable)?;
    if !guard
        .offline_browser(OfflineBrowser(state), dep, sid, client, subject)
        .await?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Some(guard))
}

pub(super) async fn current(
    state: &AppState,
    metadata: &crate::authcode::types::BearerTokenMeta,
) -> Result<bool, Response> {
    let Some(dep) = metadata.offline_dependency.as_deref() else {
        return Ok(true);
    };
    if !matches!(&metadata.sender_binding,Some(crate::authcode::types::SenderBinding::DPoP{jkt}) if jkt==dep.sender.as_str())
    {
        return Ok(false);
    }
    let mut guard = None;
    match hold(
        state,
        Some(dep),
        &metadata.client_id,
        &metadata.user_id,
        &mut guard,
    )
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
        Err(response) if response.status().is_client_error() => Ok(false),
        Err(response) => Err(response),
    }
}
