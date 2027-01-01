use super::super::super::oauth_errors::no_cache_json_error_with_iss;
use super::super::super::request_admission::enforce_no_credentials_in_uri;
use super::super::super::AppState;
use axum::{
    extract::{ConnectInfo, OriginalUri, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use std::net::SocketAddr;

use crate::util;

use super::action_admission::{
    enforce_action_rate_limit, require_device_confirmation, require_result_user_code,
    resolve_action_session, result_form_params, result_form_user_code, validate_result_form_csrf,
};
use super::response::{device_result_page_response, device_result_response};

fn verified_claims(
    session: &crate::web::auth_session::AuthSession,
    environment: uuid::Uuid,
) -> crate::device_authz::DeviceAuthentication {
    use crate::device_authz::DeviceAuthentication;
    use crate::web::auth_session::AuthenticationOrigin;
    let auth_time = i64::try_from(session.auth_time_epoch_secs).ok();
    if let Some(local) = &session.local_authentication {
        return DeviceAuthentication {
            auth_time_epoch_secs: auth_time,
            acr: session.acr.clone(),
            amr: Some(local.amr_strings()),
        };
    }
    // Browser session defaults (including iat) are not upstream evidence.
    let Some(AuthenticationOrigin::Upstream { connection_id }) = session.origin else {
        return DeviceAuthentication::default();
    };
    let Some(facts) = session.original_authentication.as_ref().filter(|facts| {
        facts.context.environment_id == environment
            && facts.context.connection_id == connection_id
            && auth_time == Some(facts.auth_time)
            && i64::try_from(session.created_at_epoch_secs).is_ok_and(|created| {
                facts.matches_session(&session.user_id, facts.auth_time, created)
            })
    }) else {
        return DeviceAuthentication::default();
    };
    DeviceAuthentication {
        auth_time_epoch_secs: Some(facts.auth_time),
        acr: facts.acr.clone(),
        amr: facts.amr.clone(),
    }
}

pub(in crate::web) async fn device_approve(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    form: Result<
        axum::extract::Form<Vec<(String, String)>>,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    if !state.cfg.grant_runtime().device_authorization_enabled() {
        return no_cache_json_error_with_iss(
            StatusCode::NOT_FOUND,
            "not_found",
            None,
            state.issuer.as_str(),
        );
    }
    if let Err(resp) = enforce_no_credentials_in_uri(&uri, state.issuer.as_str()) {
        return resp;
    }
    let params = match result_form_params(form) {
        Ok(params) => params,
        Err(response) => return response,
    };
    let user_code = result_form_user_code(&params);
    if let Err(response) = validate_result_form_csrf(&state, &headers, &params).await {
        return response;
    }
    let user_code = match require_result_user_code(user_code.as_deref()) {
        Ok(user_code) => user_code,
        Err(response) => return response,
    };
    if let Err(response) = enforce_action_rate_limit(
        &state,
        remote,
        &headers,
        "device approval rate limiter unavailable",
    )
    .await
    {
        return response;
    }
    let session = match resolve_action_session(
        &state,
        &headers,
        "Sign in before approving a device authorization request.",
    )
    .await
    {
        Ok(session) => session,
        Err(response) => return response,
    };

    if let Err(response) = require_device_confirmation(&params) {
        return response;
    }

    let claims = verified_claims(&session, state.environment_id);
    let approved = match state
        .device
        .code_store
        .try_approve_with_policy_async(
            user_code.clone(),
            session.user_id.clone(),
            session.local_authentication,
            claims,
            Some(&state.cfg.effective_local_auth_policy()),
        )
        .await
    {
        Ok(approved) => approved,
        Err(err) => {
            tracing::error!(error = %err, "device approval store unavailable");
            return device_result_page_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Temporarily Unavailable",
                "Device authorization is temporarily unavailable. Please try again.",
            );
        }
    };
    if approved {
        let user_code_hash = aegaeon_crypto::hash::sha256_hex(user_code.as_bytes());
        tracing::info!(
            target: "audit",
            event = "device_authz_approved",
            user_code_hash = %user_code_hash,
            user_id = %session.user_id,
            "device authorization approved"
        );
        let html = crate::device_authz::render_result_page(
            "Device Authorized",
            "You have authorized the device. You may close this window.",
        );
        let mut response = Html(html).into_response();
        util::apply_no_cache_headers(&mut response);
        response
    } else {
        let html = crate::device_authz::render_result_page(
            "Error",
            "The code is invalid, expired, or has already been used.",
        );
        device_result_response(StatusCode::BAD_REQUEST, html)
    }
}

pub(in crate::web) async fn device_deny(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    form: Result<
        axum::extract::Form<Vec<(String, String)>>,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    if !state.cfg.grant_runtime().device_authorization_enabled() {
        return no_cache_json_error_with_iss(
            StatusCode::NOT_FOUND,
            "not_found",
            None,
            state.issuer.as_str(),
        );
    }
    if let Err(resp) = enforce_no_credentials_in_uri(&uri, state.issuer.as_str()) {
        return resp;
    }
    let params = match result_form_params(form) {
        Ok(params) => params,
        Err(response) => return response,
    };
    let user_code = result_form_user_code(&params);
    if let Err(response) = validate_result_form_csrf(&state, &headers, &params).await {
        return response;
    }
    let user_code = match require_result_user_code(user_code.as_deref()) {
        Ok(user_code) => user_code,
        Err(response) => return response,
    };
    if let Err(response) = enforce_action_rate_limit(
        &state,
        remote,
        &headers,
        "device denial rate limiter unavailable",
    )
    .await
    {
        return response;
    }
    let session = match resolve_action_session(
        &state,
        &headers,
        "Sign in before denying a device authorization request.",
    )
    .await
    {
        Ok(session) => session,
        Err(response) => return response,
    };

    let denied = match state
        .device
        .code_store
        .try_deny_async(user_code.clone())
        .await
    {
        Ok(denied) => denied,
        Err(err) => {
            tracing::error!(error = %err, "device denial store unavailable");
            return device_result_page_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Temporarily Unavailable",
                "Device authorization is temporarily unavailable. Please try again.",
            );
        }
    };
    if denied {
        let user_code_hash = aegaeon_crypto::hash::sha256_hex(user_code.as_bytes());
        tracing::info!(
            target: "audit",
            event = "device_authz_denied",
            user_code_hash = %user_code_hash,
            user_id = %session.user_id,
            "device authorization denied"
        );
        let html = crate::device_authz::render_result_page(
            "Authorization Denied",
            "You have denied the device authorization request. You may close this window.",
        );
        let mut response = Html(html).into_response();
        util::apply_no_cache_headers(&mut response);
        response
    } else {
        let html = crate::device_authz::render_result_page(
            "Error",
            "The code is invalid, expired, or has already been used.",
        );
        device_result_response(StatusCode::BAD_REQUEST, html)
    }
}

#[cfg(test)]
mod tests {
    use super::verified_claims;
    use crate::device_authz::DeviceAuthentication;
    use crate::organizations::authentication::OriginalAuthentication;
    use crate::web::auth_session::{AuthSession, AuthenticationOrigin};
    use uuid::Uuid;

    #[test]
    fn upstream_device_approval_omits_session_defaults() {
        let environment = Uuid::new_v4();
        let mut verified =
            OriginalAuthentication::fixture(environment, Uuid::new_v4(), "user", 900, 1000);
        let mut session = AuthSession {
            origin: Some(AuthenticationOrigin::Upstream {
                connection_id: verified.context.connection_id,
            }),
            user_id: "user".into(),
            created_at_epoch_secs: 1000,
            auth_time_epoch_secs: 900,
            expires_at_epoch_secs: 1200,
            acr: Some("default".into()),
            amr: Some(vec!["pwd".into()]),
            upstream_owner: None,
            original_authentication: None,
            local_authentication: None,
            claim_release_policy: None,
            upstream_logout: None,
        };
        assert_eq!(
            verified_claims(&session, environment),
            DeviceAuthentication::default()
        );
        session.original_authentication = Some(verified.clone());
        assert_eq!(
            verified_claims(&session, environment),
            DeviceAuthentication {
                auth_time_epoch_secs: Some(900),
                acr: verified.acr.take(),
                amr: verified.amr.take(),
            }
        );
        session.original_authentication = Some(verified);
        assert_eq!(
            verified_claims(&session, environment),
            DeviceAuthentication {
                auth_time_epoch_secs: Some(900),
                ..Default::default()
            }
        );
        session.auth_time_epoch_secs = 1000;
        assert_eq!(
            verified_claims(&session, environment),
            DeviceAuthentication::default()
        );
    }
}
