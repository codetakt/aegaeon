use super::oauth_audit::{require_oauth_audit, OAuthAuditEvent};
use super::oauth_errors::no_cache_json_error_with_iss;
use super::request_admission::{enforce_content_type, enforce_no_credentials_in_uri};
use super::{
    downstream_profile_violation_response, request_id_from_headers,
    resolve_downstream_profile_for_endpoint, transport_rejection,
    validate_downstream_endpoint_auth_profile, AppState,
};
use axum::{
    extract::{ConnectInfo, OriginalUri, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::net::SocketAddr;

use crate::authcode::store::ClientBoundRevocationOutcome;
use crate::authcode::token::TokenPolicyError;
use crate::authcode::types::AccessToken;
use crate::util;

use super::accept;
#[cfg(test)]
mod basic_auth_tests;
mod client_auth;
mod forms;
mod introspection;
mod jwt_introspection;
#[cfg(test)]
mod tests;

use accept::Representation;
use client_auth::{
    introspection_requesting_client_id, revocation_requesting_client_id,
    AuthenticatedIntrospectionClient,
};
pub(super) use forms::{parse_introspect_form, parse_revoke_form};
use forms::{required_lifecycle_token, IntrospectForm};
#[cfg(test)]
pub(in crate::web) use introspection::{
    active_introspection_body as active_introspection_body_for_tests,
    finalize_introspection_response as finalize_introspection_response_for_tests,
};
use introspection::{
    active_introspection_body, finalize_introspection_response,
    introspection_token_visible_to_client, require_introspection_token,
};

async fn authenticate_introspection_client(
    state: &AppState,
    headers: &HeaderMap,
    form: &IntrospectForm,
    issuer_base: &str,
) -> Result<AuthenticatedIntrospectionClient, Response> {
    let introspect_client = match introspection_requesting_client_id(state, headers, form).await {
        Ok(context) => context,
        Err(resp) => return Err(resp),
    };
    let profile = match resolve_downstream_profile_for_endpoint(
        state,
        issuer_base,
        &introspect_client.client_id,
        "introspection",
    )
    .await
    {
        Ok(profile) => profile,
        Err(response) => return Err(response),
    };
    if let Err(violation) =
        validate_downstream_endpoint_auth_profile(&profile, introspect_client.client_auth_method)
    {
        return Err(downstream_profile_violation_response(
            violation,
            "introspection",
            "token_introspection",
            issuer_base,
        ));
    }
    Ok(introspect_client)
}

fn inactive_introspection_response(
    state: &AppState,
    representation: Representation,
    introspect_client: &AuthenticatedIntrospectionClient,
) -> Response {
    finalize_introspection_response(
        state,
        representation,
        json!({ "active": false }),
        Some(introspect_client.client_id.as_str()),
    )
}

fn token_store_introspection_error(state: &AppState, err: impl std::fmt::Display) -> Response {
    tracing::error!(
        target: "oauth",
        error = %err,
        "token store access lookup failed during introspection"
    );
    no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("token store unavailable"),
        state.issuer.as_str(),
    )
}

async fn active_access_token_introspection_response(
    state: &AppState,
    representation: Representation,
    token: &str,
    access_token: &AccessToken,
    introspect_client: &AuthenticatedIntrospectionClient,
) -> Response {
    if access_token.token != token {
        return inactive_introspection_response(state, representation, introspect_client);
    }
    let meta = match state
        .tokens
        .store
        .try_get_bearer_meta_async(token.to_string())
        .await
    {
        Ok(meta) => meta,
        Err(error) => return token_store_introspection_error(state, error),
    };
    // Selected Organizations recipients are resolved by the mandatory current
    // target-registration check below, equally for JSON and signed responses.
    if representation == Representation::Alternate
        && meta
            .as_ref()
            .is_none_or(|meta| meta.selected_organization.is_none())
        && !introspection::signed_introspection_recipient(
            access_token,
            meta.as_ref(),
            &introspect_client.client_id,
        )
    {
        return inactive_introspection_response(state, representation, introspect_client);
    }
    if (access_token.client_credentials_digest.is_some()
        || meta
            .as_ref()
            .is_some_and(|meta| meta.client_credentials_grant.is_some()))
        && introspect_client.client_auth_method == "none"
    {
        return inactive_introspection_response(state, representation, introspect_client);
    }
    let visible = match introspection_token_visible_to_client(
        state,
        access_token,
        meta.as_ref(),
        Some(introspect_client.client_id.as_str()),
    )
    .await
    {
        Ok(visible) => visible,
        Err(response) => return response,
    };
    if !visible {
        return inactive_introspection_response(state, representation, introspect_client);
    }
    // Caller visibility precedes the independent grant lookup and its errors.
    match state
        .tokens
        .store
        .try_verify_access_token_async(token.to_string())
        .await
    {
        Ok(Some(current))
            if serde_json::to_value(&current)
                .ok()
                .zip(serde_json::to_value(access_token).ok())
                .is_some_and(|(current, observed)| current == observed) => {}
        Ok(_) => return inactive_introspection_response(state, representation, introspect_client),
        Err(error) => return token_store_introspection_error(state, error),
    }
    if let Some(meta) = meta.as_ref() {
        match state
            .tokens
            .validator
            .validate_refresh_parent_async(meta)
            .await
        {
            Ok(()) => {}
            Err(TokenPolicyError::RefreshParentRevoked) => {
                return inactive_introspection_response(state, representation, introspect_client);
            }
            Err(error) => return token_store_introspection_error(state, error),
        }
    }
    let body = match active_introspection_body(state, access_token, meta.as_ref()).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if body.get("active").and_then(serde_json::Value::as_bool) == Some(true) {
        match introspection::validate_introspection_jwt(state, access_token, meta.as_ref()) {
            Ok(true) => {}
            Ok(false) => {
                return inactive_introspection_response(state, representation, introspect_client)
            }
            Err(response) => return response,
        }
    }
    finalize_introspection_response(
        state,
        representation,
        body,
        Some(introspect_client.client_id.as_str()),
    )
}

async fn introspect_access_token(
    state: &AppState,
    representation: Representation,
    token: &str,
    introspect_client: &AuthenticatedIntrospectionClient,
) -> Response {
    match state
        .tokens
        .store
        .try_observe_access_record_async(token.to_string())
        .await
    {
        Ok(Some(access_token)) => {
            active_access_token_introspection_response(
                state,
                representation,
                token,
                &access_token,
                introspect_client,
            )
            .await
        }
        Ok(None) => inactive_introspection_response(state, representation, introspect_client),
        Err(err) => token_store_introspection_error(state, err),
    }
}

pub(super) async fn introspect(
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
    let issuer_base = state.issuer.as_str();
    if let Err(kind) = state.transport.enforce(Some(remote), &headers) {
        return transport_rejection(&state, kind);
    }
    if let Err(resp) = enforce_no_credentials_in_uri(&uri, issuer_base) {
        return resp;
    }
    if let Err(resp) =
        enforce_content_type(&headers, "application/x-www-form-urlencoded", issuer_base)
    {
        return resp;
    }
    let form = match parse_introspect_form(form, issuer_base) {
        Ok(form) => form,
        Err(resp) => return resp,
    };
    if let Err(response) =
        client_auth::require_introspection_authentication_attempt(&state, &headers, &form)
    {
        return response;
    }
    let state = match client_auth::introspection_request_state(&state, &headers, &form).await {
        Ok(state) => state,
        Err(response) => return response,
    };
    let issuer_base = state.issuer.as_str();
    let introspect_client =
        match authenticate_introspection_client(&state, &headers, &form, issuer_base).await {
            Ok(context) => context,
            Err(resp) => return resp,
        };
    let token = match require_introspection_token(form, issuer_base) {
        Ok(token) => token,
        Err(resp) => return resp,
    };
    let representation = match jwt_introspection::negotiate_introspection_response(&state, &headers)
    {
        Ok(representation) => representation,
        Err(response) => return response,
    };
    introspect_access_token(&state, representation, &token, &introspect_client).await
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    form: Result<
        axum::extract::Form<Vec<(String, String)>>,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    let issuer_base = state.issuer.as_str();
    let request_id = request_id_from_headers(&headers);
    if let Err(kind) = state.transport.enforce(Some(remote), &headers) {
        return transport_rejection(&state, kind);
    }
    if let Err(resp) = enforce_no_credentials_in_uri(&uri, issuer_base) {
        return resp;
    }
    if let Err(resp) =
        enforce_content_type(&headers, "application/x-www-form-urlencoded", issuer_base)
    {
        return resp;
    }
    let form = match parse_revoke_form(form, issuer_base) {
        Ok(form) => form,
        Err(resp) => return resp,
    };

    let revoke_client = match revocation_requesting_client_id(&state, &headers, &form).await {
        Ok(context) => context,
        Err(resp) => return resp,
    };
    if let Some(client_id) = revoke_client.client_id.as_deref() {
        let profile = match resolve_downstream_profile_for_endpoint(
            &state,
            issuer_base,
            client_id,
            "revocation",
        )
        .await
        {
            Ok(profile) => profile,
            Err(response) => return response,
        };
        if let Err(violation) =
            validate_downstream_endpoint_auth_profile(&profile, revoke_client.client_auth_method)
        {
            return downstream_profile_violation_response(
                violation,
                "revocation",
                "token_revocation",
                issuer_base,
            );
        }
    }

    let token = match required_lifecycle_token(form.token, issuer_base) {
        Ok(token) => token,
        Err(response) => return response,
    };

    if let Err(response) = require_oauth_audit(
        &state,
        issuer_base,
        OAuthAuditEvent {
            event_type: "oauth.token.revocation.requested.v1",
            category: "token",
            outcome: "requested",
            severity: "info",
            actor_type: "client",
            actor_id: revoke_client.client_id.as_deref(),
            target_type: "token",
            target_id: None,
            request_id: request_id.as_str(),
            data: json!({
                "tokenHash": util::secret_log_fingerprint(&token)
            }),
        },
    )
    .await
    {
        return response;
    }

    match state
        .tokens
        .store
        .try_revoke_token_for_client_async(token.clone(), revoke_client.client_id.clone())
        .await
    {
        Ok(ClientBoundRevocationOutcome::Revoked | ClientBoundRevocationOutcome::Unknown) => {}
        Ok(ClientBoundRevocationOutcome::OwnerMismatch) => {
            return util::invalid_client_response(
                "token_revocation",
                "Client authentication failed",
            );
        }
        Err(err) => {
            tracing::error!(error=%err, "token revocation store operation failed");
            return no_cache_json_error_with_iss(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                Some("token revocation store unavailable"),
                issuer_base,
            );
        }
    }

    let mut response = StatusCode::OK.into_response();
    util::apply_no_cache_headers(&mut response);
    response
}
