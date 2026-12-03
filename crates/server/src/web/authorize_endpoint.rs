mod consent;
mod hosted;
mod issue;
mod session;

pub(super) use consent::submit as consent_submit;

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, State},
    http::{Method, Request},
    response::Response,
};
use std::net::SocketAddr;

use crate::end_user_profiles;
use crate::util;

use issue::{authorize_error_context, commit_authorize_code_response};

use super::authorize_context::{
    build_authorize_input_context, state_for_authorization_observation,
};
use super::authorize_login_redirect::authorize_login_redirect_response;
use super::request_admission::enforce_no_credentials_in_authorize_uri;
use super::{authorize_error_response, request_id_from_headers, transport_rejection, AppState};
use session::{
    authorize_decide_session, complete_authorize_stepup, resolve_authorize_session_state,
};

pub(in crate::web) use session::{
    authorize_requested_max_age, authorize_selected_acr, stepup_request_id,
};

async fn load_authorize_local_profile(
    state: &AppState,
    user_id: &str,
    request: &crate::authcode::types::AuthorizationRequest,
) -> Result<Option<end_user_profiles::OidcProfileClaims>, anyhow::Error> {
    let profile = end_user_profiles::load_user_profile_for_subject(
        &state.db_pool,
        state.issuer.as_str(),
        user_id,
    )
    .await
    .map(|record| {
        record.map(|record| end_user_profiles::oidc_profile_claims_from_record(&record))
    })?;
    // Mapping here is the ID Token adapter; ordinary OAuth grants have no
    // ID Token output and must not depend on its attribute contract.
    if !request
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .any(|scope| scope == "openid")
    {
        return Ok(profile);
    }
    let expected_revision = if state.runtime_authority.requires_runtime_request_admission() {
        Some(state.runtime_authority.revision()?)
    } else {
        None
    };
    let mapped = crate::attribute_mapping::load_oidc_mapping(
        &state.db_pool,
        state.issuer.as_str(),
        user_id,
        &request.client_id,
        aegaeon_attribute_mapping::Surface::IdToken,
        request
            .scope
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        expected_revision.as_ref(),
    )
    .await?;
    if let Some(mapped) = mapped {
        Ok(Some(end_user_profiles::OidcProfileClaims {
            mapped: Some(mapped),
            ..Default::default()
        }))
    } else {
        Ok(profile)
    }
}

pub(super) async fn authorize(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    let issuer_base = state.issuer.as_str();
    let headers = request.headers().clone();
    if let Err(kind) = state.transport.enforce(Some(remote), &headers) {
        return transport_rejection(&state, kind);
    }
    if let Err(resp) = enforce_no_credentials_in_authorize_uri(&uri, issuer_base) {
        return resp;
    }
    let source = match state.transport.rate_limit_subject(Some(remote), &headers) {
        Ok(source) => source,
        Err(kind) => return transport_rejection(&state, kind),
    };
    if let Err(response) = super::authorization_transactions::admit_source(&state, &source).await {
        return response;
    }
    let mut ctx = match load_authorize_context(&state, &headers, &uri, request).await {
        Ok(ctx) => ctx.with_browser_locale(&state, &headers),
        Err(mut response) => {
            util::apply_no_cache_headers(&mut response);
            return response;
        }
    };
    let state = state_for_authorization_observation(&state, &ctx.observation);
    let decision = match authorize_decide_session(&state, &headers, &ctx, issuer_base).await {
        Ok(decision) => decision,
        Err(mut response) => {
            util::apply_no_cache_headers(&mut response);
            return response;
        }
    };
    let mut resolved_session = None;
    let active_auth_required = !ctx.reauthenticated
        && (ctx.prompt.contains("login") || authorize_requested_max_age(&ctx.req) == Some(0));
    if decision.stepup_required && decision.current_session.is_some() && !active_auth_required {
        let session = match resolve_authorize_session_state(&decision, issuer_base).await {
            Ok(session) => session,
            Err(mut response) => {
                util::apply_no_cache_headers(&mut response);
                return response;
            }
        };
        match complete_authorize_stepup(&state, &ctx, &decision, &session, issuer_base).await {
            Ok(()) => resolved_session = Some(session),
            Err(mut response) if response.status().is_server_error() => {
                util::apply_no_cache_headers(&mut response);
                return response;
            }
            Err(mut response) => {
                // Unmet step-up must never reach code issuance. Today
                // `stepup_required` implies `needs_login`, so the login
                // redirect below handles this arm; if that implication is
                // ever broken, fail closed here instead of proceeding.
                if !decision.needs_login {
                    util::apply_no_cache_headers(&mut response);
                    return response;
                }
            }
        }
    }
    if decision.needs_login && resolved_session.is_none() {
        return authorize_login_redirect_response(
            &state,
            &ctx,
            decision.selected_acr.as_deref(),
            issuer_base,
        )
        .await;
    }
    let session = match resolved_session {
        Some(session) => session,
        None => match resolve_authorize_session_state(&decision, issuer_base).await {
            Ok(session) => session,
            Err(mut response) => {
                util::apply_no_cache_headers(&mut response);
                return response;
            }
        },
    };
    if !decision.stepup_required {
        if let Err(response) =
            complete_authorize_stepup(&state, &ctx, &decision, &session, issuer_base).await
        {
            let mut response = response;
            util::apply_no_cache_headers(&mut response);
            return response;
        }
    }
    match consent::prepare(&state, &mut ctx, &session).await {
        Ok(Some(response)) | Err(response) => return response,
        Ok(None) => {}
    }
    finish_authorization(&state, ctx, &session).await
}

async fn load_authorize_context(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    request: Request<Body>,
) -> Result<super::authorize_context::AuthorizeRequestContext, Response> {
    let request_id = request_id_from_headers(headers);
    // Preserve the actual method/URI for admission. Only GET/HEAD may resume an
    // opaque login URI; POST parameters are exclusively in the bounded form.
    if request.method() != Method::POST {
        if let Some(ctx) = super::authorize_reauthentication::resume_context(
            state,
            headers,
            uri,
            request_id.clone(),
        )
        .await?
        {
            return Ok(ctx);
        }
    }
    let input = super::authorize_input::admit(uri, request, &state.issuer).await?;
    build_authorize_input_context(
        state,
        input,
        None,
        &state.issuer,
        request_id,
        state.presentation_for(headers, None).locale,
    )
    .await
}

async fn finish_authorization(
    state: &AppState,
    ctx: super::authorize_context::AuthorizeRequestContext,
    session: &session::AuthorizeSessionState,
) -> Response {
    let issuer_base = state.issuer.as_str();
    let Ok(local_profile) = load_authorize_local_profile(state, &session.user_id, &ctx.req).await
    else {
        return authorize_error_response(
            authorize_error_context(
                state,
                &ctx.req,
                ctx.response_mode,
                issuer_base,
                ctx.state_for_echo.as_deref(),
                ctx.presentation(state).locale,
            ),
            "server_error",
            Some("failed to load local profile"),
        );
    };
    commit_authorize_code_response(state, ctx, session, local_profile, issuer_base).await
}
