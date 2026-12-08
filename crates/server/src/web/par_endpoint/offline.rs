use super::{client_auth::ParClientContext, form::ParForm, ParResolvedParameters};
use crate::offline_consent::{policy, qualifying_request, registration, Binding, Registration};
use crate::web::{authorize_context, client_request_snapshot, oauth_errors, AppState};
use axum::{http::StatusCode, response::Response};

pub(super) async fn authentication_state(
    state: &AppState,
    client_id: &str,
    form: &ParForm,
) -> Result<(AppState, Option<Registration>), Response> {
    let might_request_offline = form.request.is_some()
        || form
            .scope
            .as_deref()
            .is_some_and(|s| s.split(' ').any(|v| v == "offline_access"));
    if might_request_offline && state.runtime_authority.authorization_runtime().is_some() {
        let observed =
            authorize_context::observe_authorization(state, client_id, &state.issuer).await?;
        if observed.offline_registration.is_some() {
            return Ok((
                authorize_context::state_for_authorization_observation(state, &observed),
                observed.offline_registration,
            ));
        }
    }
    Ok((
        client_request_snapshot::request_state(state, &[client_id])?,
        None,
    ))
}

pub(super) async fn bind(
    client: &ParClientContext,
    resolved: &ParResolvedParameters,
    verified_proof: bool,
) -> Result<Option<Binding>, Response> {
    let Some(observed) = &client.offline_registration else {
        return Ok(None);
    };
    let state = &client.state;
    let Some(request) = qualifying_request(
        &state.issuer,
        &resolved.response_type,
        resolved.scope.as_deref(),
        resolved.resource.as_deref(),
        resolved.authorization_details.as_ref(),
    ) else {
        return Ok(None);
    };
    let error = |status, code, detail| {
        oauth_errors::no_cache_json_error_with_iss(status, code, Some(detail), &state.issuer)
    };
    let unavailable = |_| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "offline permission policy unavailable",
        )
    };
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(unavailable)?;
    let mut tx = connection.begin().await.map_err(unavailable)?;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    sqlx::query("SET LOCAL statement_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    let current = registration::current(
        &mut tx,
        observed.environment_id,
        observed.registration_id,
        true,
    )
    .await
    .map_err(unavailable)?;
    let policy = policy::read(
        &mut tx,
        observed.environment_id,
        observed.registration_id,
        &request.target,
        true,
    )
    .await
    .map_err(unavailable)?;
    let binding =
        if let Some(policy) = policy.filter(|p| p.enabled && p.binding.registration == *observed) {
            let Some(current) = current else {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "client no longer qualifies for offline permission",
                ));
            };
            if !policy::is_current(&mut tx, &current, &policy, &request)
                .await
                .map_err(unavailable)?
            {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "offline permission policy or registration changed",
                ));
            }
            if !verified_proof
                || !client.client_authenticated
                || resolved.code_challenge_method != "S256"
            {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "offline permission requires authenticated PAR, DPoP and S256 PKCE",
                ));
            }
            Some(policy.binding)
        } else {
            None
        };
    crate::organizations::request_work::async_store::admit_current_commit().map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    connection.release().await;
    Ok(binding)
}
