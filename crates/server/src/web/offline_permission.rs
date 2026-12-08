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

/// Keep the authoritative browser session, policy and saved approval locked through
/// code publication. Recheck session time after any wait for an approval lock.
pub(super) async fn browser_publication(
    state: &AppState,
    dependency: Option<&Dependency>,
    sid: Option<&str>,
    client: &str,
    subject: &str,
) -> Result<Option<crate::dcr_persistence::admitted_connection::AdmittedConnection>, StatusCode> {
    let Some(dep) = dependency else {
        return Ok(None);
    };
    let sid = sid.ok_or(StatusCode::UNAUTHORIZED)?;
    let unavailable = |_| StatusCode::SERVICE_UNAVAILABLE;
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(unavailable)?;
    connection.begin_raw(None).await.map_err(unavailable)?;
    let mut tx = connection.begin().await.map_err(unavailable)?;
    if !dep
        .live(&mut tx, state.environment_id, client, subject)
        .await
        .map_err(unavailable)?
        || super::saved_permissions::browser_owner(state, &mut tx, sid).await?
            != dep.authority.end_user_id
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    crate::organizations::request_work::async_store::admit_current_commit().map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Some(connection))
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
