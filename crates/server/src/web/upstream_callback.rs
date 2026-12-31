use super::auth_session::{AuthSessionTimes, SessionAuthentication};
use super::auth_session_flow::create_bound_auth_session_or_error_response_async;
mod authentication;
mod scoped;
use super::form_helpers::build_session_set_cookie;
use super::oauth_errors::json_error_with_iss;
use super::request_admission::enforce_no_credentials_in_callback_uri;
use super::upstream_callback_connection::validate_and_hydrate_upstream_callback_connection;
use super::upstream_callback_exchange::perform_upstream_callback_exchange;
use super::upstream_callback_session_failure_audit::record_upstream_callback_session_failure_audit;
use super::upstream_callback_state::{
    consume_upstream_callback_context, handle_upstream_callback_error,
    validate_upstream_callback_issuer, UpstreamCallbackQuery,
};
use super::upstream_callback_users::{
    persist_upstream_callback_refresh_token, record_upstream_callback_audit,
    resolve_upstream_callback_user, sync_upstream_callback_projection,
    UpstreamCallbackUserResolution,
};
use super::upstream_logout_sessions::build_upstream_logout_session;
use super::{
    clock_error_response, no_cache_redirect_response, now_epoch_secs, request_id_from_headers,
    transport_rejection, AppState,
};
use axum::{
    extract::{ConnectInfo, OriginalUri, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
};

use std::net::SocketAddr;

use crate::organizations::request_work::async_store;

use crate::oidc::{IdToken, OidcDiscovery};
use crate::upstream::UpstreamAuthRequest;

#[derive(Clone, Copy)]
struct CallbackBrowser<'a> {
    headers: &'a HeaderMap,
    request_id: &'a str,
}

async fn upstream_session_times(
    state: &AppState,
    request: &UpstreamAuthRequest,
    user: &UpstreamCallbackUserResolution,
    request_id: &str,
) -> Result<AuthSessionTimes, Response> {
    let created_at_epoch_secs = match now_epoch_secs() {
        Ok(now) => now,
        Err(_) => {
            record_upstream_callback_session_failure_audit(
                &state.db_pool,
                request,
                &user.user_id,
                request_id,
                "server_clock_unavailable",
            )
            .await;
            return Err(clock_error_response(state.issuer.as_str()));
        }
    };
    let Some(session_times) =
        AuthSessionTimes::from_upstream(created_at_epoch_secs, user.auth_time)
    else {
        record_upstream_callback_session_failure_audit(
            &state.db_pool,
            request,
            &user.user_id,
            request_id,
            "upstream_auth_time_invalid",
        )
        .await;
        return Err(json_error_with_iss(
            StatusCode::BAD_GATEWAY,
            "invalid_grant",
            Some("upstream id_token auth_time is invalid"),
            state.issuer.as_str(),
        ));
    };
    Ok(session_times)
}

async fn finalize_upstream_callback_response(
    state: &AppState,
    request: &UpstreamAuthRequest,
    discovery: &OidcDiscovery,
    id_token: &IdToken,
    user: &UpstreamCallbackUserResolution,
    original: authentication::Captured,
    browser: CallbackBrowser<'_>,
) -> Response {
    let request_id = browser.request_id;
    let acr = id_token
        .claims
        .acr
        .clone()
        .or(request.acr.clone())
        .or(state.cfg.default_acr.clone());
    let upstream_logout = build_upstream_logout_session(
        request.logout_policy.as_ref(),
        &request.issuer,
        discovery,
        id_token,
        request,
        state.cfg.upstream().outbound_allowed_domains(),
    );
    let session_times = match upstream_session_times(state, request, user, request_id).await {
        Ok(times) => times,
        Err(response) => return response,
    };
    let sid = match create_bound_auth_session_or_error_response_async(
        &state.browser_auth.auth_sessions,
        state.issuer.as_str(),
        user.user_id.clone(),
        session_times,
        SessionAuthentication {
            origin: super::auth_session::AuthenticationOrigin::Upstream {
                connection_id: request.context.connection_id,
            },
            local: None,
            acr,
            amr: original
                .authentication
                .as_ref()
                .and_then(|facts| facts.amr.clone()),
            claim_release_policy: request.claim_release_policy.clone(),
            upstream_logout,
            original: original.authentication,
            upstream_owner: original.owner,
        },
    )
    .await
    {
        Ok(sid) => sid,
        Err(response) => {
            record_upstream_callback_session_failure_audit(
                &state.db_pool,
                request,
                &user.user_id,
                request_id,
                "auth_session_store_unavailable",
            )
            .await;
            return response;
        }
    };
    if let Err(response) = super::authorize_reauthentication::federated::complete(
        state,
        browser.headers,
        request,
        &sid,
    )
    .await
    {
        // No cookie was disclosed. Retire this newly allocated session if the
        // provider evidence or the original continuation could not be accepted.
        if state
            .browser_auth
            .auth_sessions
            .try_delete_async(sid.clone())
            .await
            .is_err()
        {
            return scoped::unavailable(state);
        }
        return response;
    }
    upstream_session_response(state, request, &sid)
}

fn upstream_session_response(
    state: &AppState,
    request: &UpstreamAuthRequest,
    sid: &str,
) -> Response {
    let redirect_to = request.return_to.as_deref().unwrap_or("/");
    let mut response = no_cache_redirect_response(redirect_to);
    if let Ok(value) = HeaderValue::from_str(&build_session_set_cookie(
        sid,
        state.browser_auth.auth_sessions.cookie_ttl_secs(),
    )) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

pub(super) async fn upstream_callback(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(connection): Path<String>,
    Query(params): Query<UpstreamCallbackQuery>,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    let issuer_base = state.issuer.as_str();
    let request_id = request_id_from_headers(&headers);
    if let Err(kind) = state.transport.enforce(Some(remote), &headers) {
        return transport_rejection(&state, kind);
    }
    if let Err(resp) = enforce_no_credentials_in_callback_uri(&uri, issuer_base) {
        return resp;
    }
    let callback = match consume_upstream_callback_context(
        &state,
        &params,
        &headers,
        &connection,
        issuer_base,
    )
    .await
    {
        Ok(callback) => callback,
        Err(response) => return response,
    };
    let cookie_state = callback.request.state.clone();
    let mut response = complete_bound_upstream_callback(
        &state,
        &params,
        callback,
        &connection,
        CallbackBrowser {
            headers: &headers,
            request_id: &request_id,
        },
    )
    .await;
    super::upstream_browser_binding::clear_cookie(response.headers_mut(), &cookie_state);
    response
}

async fn complete_bound_upstream_callback(
    state: &AppState,
    params: &UpstreamCallbackQuery,
    mut callback: super::upstream_callback_state::UpstreamCallbackContext,
    connection: &str,
    browser: CallbackBrowser<'_>,
) -> Response {
    let issuer_base = state.issuer.as_str();
    if let Err(response) = validate_upstream_callback_issuer(params, &callback.request, issuer_base)
    {
        return response;
    }
    if let Some(response) = handle_upstream_callback_error(params, &callback.request, issuer_base) {
        return response;
    }
    let Some(code) = callback.code.as_deref() else {
        return json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code is required"),
            issuer_base,
        );
    };
    if let Err(response) = validate_and_hydrate_upstream_callback_connection(
        &state.db_pool,
        &mut callback.request,
        connection,
        issuer_base,
    )
    .await
    {
        return response;
    }

    let exchange =
        match perform_upstream_callback_exchange(state, &callback.request, code, issuer_base).await
        {
            Ok(exchange) => exchange,
            Err(response) => return response,
        };
    persist_callback_for_browser(state, &callback.request, &exchange, browser).await
}

#[cfg(test)]
async fn persist_bound_upstream_callback(
    state: &AppState,
    request: &UpstreamAuthRequest,
    exchange: &super::upstream_callback_exchange::UpstreamCallbackExchange,
    request_id: &str,
) -> Response {
    persist_callback_for_browser(
        state,
        request,
        exchange,
        CallbackBrowser {
            headers: &HeaderMap::new(),
            request_id,
        },
    )
    .await
}

async fn persist_callback_for_browser(
    state: &AppState,
    request: &UpstreamAuthRequest,
    exchange: &super::upstream_callback_exchange::UpstreamCallbackExchange,
    browser: CallbackBrowser<'_>,
) -> Response {
    let request_id = browser.request_id;
    match async_store::task_owner() {
        Ok(Some(owner)) => return scoped::persist(state, request, exchange, browser, owner).await,
        Err(_) => return scoped::unavailable(state),
        Ok(None) => {}
    }
    let issuer_base = state.issuer.as_str();
    let unavailable = || {
        json_error_with_iss(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            Some("upstream callback storage is unavailable"),
            issuer_base,
        )
    };
    if async_store::ensure_environment_if_scoped(request.context.environment_id).is_err() {
        return unavailable();
    }
    let mut connection =
        match crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(
            &state.db_pool,
        )
        .await
        {
            Ok(connection) => connection,
            Err(_) => return unavailable(),
        };
    let result =
        persist_callback_records(&mut connection, request, exchange, issuer_base, request_id).await;
    connection.release().await;
    let (user, original) = match result {
        Ok(value) => value,
        Err(response) => return response,
    };
    if async_store::ensure_environment_if_scoped(request.context.environment_id).is_err() {
        return unavailable();
    }
    finalize_upstream_callback_response(
        state,
        request,
        &exchange.discovery,
        &exchange.id_token,
        &user,
        original,
        browser,
    )
    .await
}

async fn persist_callback_records(
    connection: &mut crate::dcr_persistence::admitted_connection::AdmittedConnection,
    request: &UpstreamAuthRequest,
    exchange: &super::upstream_callback_exchange::UpstreamCallbackExchange,
    issuer_base: &str,
    request_id: &str,
) -> Result<(UpstreamCallbackUserResolution, authentication::Captured), Response> {
    let mut tx = connection.begin().await.map_err(|_| {
        json_error_with_iss(
            StatusCode::BAD_GATEWAY,
            "server_error",
            Some("failed to begin upstream callback transaction"),
            issuer_base,
        )
    })?;
    let user =
        resolve_upstream_callback_user(&mut tx, request, exchange, issuer_base, request_id).await?;
    let original =
        persist_callback_effects(&mut tx, request, exchange, &user, issuer_base, request_id)
            .await?;
    if async_store::admit_current_commit().is_err() || tx.commit().await.is_err() {
        return Err(json_error_with_iss(
            StatusCode::BAD_GATEWAY,
            "server_error",
            Some("failed to commit upstream callback transaction"),
            issuer_base,
        ));
    }
    Ok((user, original))
}

async fn persist_callback_effects(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request: &UpstreamAuthRequest,
    exchange: &super::upstream_callback_exchange::UpstreamCallbackExchange,
    user: &UpstreamCallbackUserResolution,
    issuer_base: &str,
    request_id: &str,
) -> Result<authentication::Captured, Response> {
    record_upstream_callback_audit(tx, request, &user.user_id, issuer_base, request_id).await?;
    persist_upstream_callback_refresh_token(tx, request, exchange, issuer_base).await?;
    sync_upstream_callback_projection(
        tx,
        request,
        user.local_end_user_id,
        &exchange.id_token,
        issuer_base,
    )
    .await?;
    let original = match authentication::capture(tx, request, exchange, user).await {
        Ok(value) => value,
        Err(_) => {
            return Err(json_error_with_iss(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                Some("failed to capture original authentication"),
                issuer_base,
            ))
        }
    };
    Ok(original)
}

#[cfg(test)]
mod tests;
