use axum::{http::StatusCode, response::Response};

use crate::authcode::types::TokenResponse as IssuerTokenResp;

use super::{
    oauth_audit::require_token_issue_audit, token_error_response, token_issuer_error_response,
    token_json_response, token_success_body, AppState, TokenEndpointContext,
};

async fn publication_guard(
    state: &AppState,
    ctx: &TokenEndpointContext,
) -> Result<Option<crate::application_authorization::store::PublicationGuard>, Response> {
    let Some(value) = ctx.issuer_req.code.as_ref() else {
        return Ok(None);
    };
    let code = state
        .tokens
        .issuer
        .code_store
        .try_get_code_async(value.clone())
        .await
        .map_err(|_| {
            token_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            )
        })?;
    let Some(code) = code else { return Ok(None) };
    if crate::organizations::selection::discovery_scope(code.scope.as_deref()) {
        let audience = code
            .resource
            .as_deref()
            .ok_or_else(|| token_error_response(StatusCode::BAD_REQUEST, "invalid_grant", None))?;
        super::organization_resource::discovery::permission(state, &ctx.client_id, audience)
            .await?;
    }
    let mut guard = super::application_authorization::require_current(
        state,
        code.application_grant.as_ref(),
        &ctx.client_id,
        &code.user_id,
    )
    .await?;
    Box::pin(super::offline_permission::token_publication(
        state,
        &state.tokens.issuer.token_store,
        code.offline_dependency.as_deref(),
        super::offline_permission::LocalAuthentication {
            authority: code.local_authentication.as_ref(),
            authenticated_at: Some(code.auth_time_epoch_secs),
            acr: code.acr.as_deref(),
        },
        &ctx.client_id,
        &code.user_id,
        &mut guard,
    ))
    .await?;
    Ok(guard)
}

pub(super) async fn handle_token_authorization_code_grant(
    state: &AppState,
    ctx: &TokenEndpointContext,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    let issuer_base = state.issuer.as_str();
    if let Err(response) = require_token_issue_audit(state, issuer_base, ctx, None).await {
        return response;
    }
    let application_guard = match publication_guard(state, ctx).await {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    match state
        .tokens
        .issuer
        .exchange_code_for_tokens_bound_with_grant_policy_for_token_endpoint_async(
            ctx.issuer_req.clone(),
            ctx.cnf_for_at.as_ref(),
            ctx.sender_binding.as_ref(),
            ctx.authorization_code_grant_allowed,
            ctx.refresh_grant_allowed,
        )
        .await
    {
        Ok(IssuerTokenResp::Success {
            access_token,
            token_type,
            expires_in,
            refresh_token,
            scope,
            id_token,
            authorization_details,
        }) => {
            if let Err(response) =
                super::offline_permission::finish_publication(application_guard).await
            {
                return response;
            }
            token_json_response(
                StatusCode::OK,
                token_success_body(
                    &access_token,
                    &token_type,
                    expires_in,
                    refresh_token,
                    scope,
                    id_token,
                    authorization_details,
                ),
            )
        }
        Ok(IssuerTokenResp::Error {
            error,
            error_description,
        }) => token_issuer_error_response(&error, error_description.as_deref()),
        Err(error) => token_error_response(
            StatusCode::BAD_REQUEST,
            error.oauth_error_code(),
            Some(error.oauth_error_description()),
        ),
    }
}
