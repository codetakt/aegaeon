use axum::{http::StatusCode, response::Response};
use std::time::SystemTime;

use crate::authcode::types::AccessToken;
use crate::authcode::BearerAccessTokenMint;

use super::{
    oauth_audit::require_token_issue_audit, persist_access_with_meta_async, token_error_response,
    token_internal_error_response, token_registry_state_error_response, AccessTokenPersistence,
    AppState, TokenEndpointContext, TOKEN_EXCHANGE_GRANT_TYPE,
};

mod organizations;
mod request;
mod resolution;
mod response;
mod subject;

use request::parse_token_exchange_request;
#[cfg(test)]
pub(super) use resolution::token_exchange_expires_in;
use resolution::{resolve_exchange, resolve_token_exchange_expires_in};
use response::token_exchange_success_response;
use subject::resolve_token_exchange_subject;
pub(super) use subject::validate_token_exchange_sender_binding;

#[expect(
    clippy::too_many_lines,
    reason = "existing token exchange workflow; new oversized functions remain gated"
)]
pub(super) async fn handle_token_exchange_grant(
    state: &AppState,
    ctx: &TokenEndpointContext,
    issuer_base: &str,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    if !state.cfg.grant_runtime().token_exchange_enabled() {
        return token_error_response(StatusCode::BAD_REQUEST, "unsupported_grant_type", None);
    }
    let grant_allowed = match state
        .clients
        .try_allows_grant(&ctx.client_id, TOKEN_EXCHANGE_GRANT_TYPE)
    {
        Ok(allowed) => allowed,
        Err(error) => {
            return token_registry_state_error_response("token_exchange_allows_grant", error);
        }
    };
    if !grant_allowed {
        return token_error_response(StatusCode::BAD_REQUEST, "unauthorized_client", None);
    }
    let request = match parse_token_exchange_request(ctx, issuer_base) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let (subject_access, subject_meta) =
        match resolve_token_exchange_subject(state, ctx, &request.subject_token).await {
            Ok(values) => values,
            Err(response) => return response,
        };
    if subject_meta
        .granted_scopes
        .iter()
        .any(|s| s == crate::organizations::selection::DISCOVERY_SCOPE)
    {
        return token_error_response(StatusCode::BAD_REQUEST, "invalid_grant", None);
    }
    if let Err(response) = validate_token_exchange_sender_binding(ctx, &subject_meta) {
        return response;
    }
    let resolved = match resolve_exchange(state, ctx, issuer_base, &subject_meta) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    if let Err(response) =
        organizations::validate_signed_parent(state, &subject_access, &subject_meta)
    {
        return response;
    }
    let selection =
        match organizations::prepare(state, ctx, &subject_meta, &resolved.audience).await {
            Ok(selection) => selection,
            Err(response) => return response,
        };
    if subject_meta
        .offline_dependency
        .as_deref()
        .is_some_and(|dep| {
            !dep.permits_exchange(
                &resolved.audience,
                resolved.scope.as_deref(),
                selection.is_some(),
            )
        })
    {
        return token_error_response(StatusCode::BAD_REQUEST, "invalid_target", None);
    }
    // Record the request before holding the projection's publication transaction.
    // Both operations use the same pool, which may have only one connection.
    if let Err(response) =
        require_token_issue_audit(state, issuer_base, ctx, Some(subject_meta.user_id.as_str()))
            .await
    {
        return response;
    }
    let (application_grant, mut application_guard) =
        match super::application_authorization::exchange_grant(
            state,
            ctx,
            &subject_meta,
            &resolved.audience,
        )
        .await
        {
            Ok(grant) => grant,
            Err(response) => return response,
        };
    if let Some(grant) = subject_meta.client_credentials_grant.as_ref() {
        if let Err(response) =
            super::client_credentials_authorization::bind_application_registration(
                state,
                grant.caller.registration_id,
                application_grant.as_ref(),
                application_guard.as_mut(),
            )
            .await
        {
            return response;
        }
    }
    if let Err(response) = Box::pin(super::offline_permission::token_publication(
        state,
        &state.tokens.store,
        subject_meta.offline_dependency.as_deref(),
        super::offline_permission::LocalAuthentication {
            authority: subject_meta.local_authentication.as_ref(),
            authenticated_at: subject_meta.auth_time_epoch_secs,
            acr: subject_meta.acr.as_deref(),
        },
        &ctx.client_id,
        &subject_meta.user_id,
        &mut application_guard,
    ))
    .await
    {
        return response;
    }
    let audience = resolved.audience;
    let scope = resolved.scope;
    let now = selection.as_ref().map_or_else(SystemTime::now, |selected| {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(selected.issued_at.cast_unsigned())
    });
    let hosted = subject_meta
        .exchange_grant
        .as_ref()
        .is_some_and(|grant| grant.is_hosted_invitation());
    let expires_in = if let Some(selection) = &selection {
        (selection.decision.expires_at - selection.issued_at).cast_unsigned()
    } else {
        match resolve_token_exchange_expires_in(
            &subject_meta,
            if hosted {
                state.tokens.issuer.access_token_ttl_secs().min(300)
            } else {
                state.tokens.issuer.access_token_ttl_secs()
            },
            now,
        ) {
            Ok(value) => value,
            Err(response) => return response,
        }
    };
    let hosted_expires_at = if hosted {
        let field = match request::hosted_expiry_field(&ctx.params, issuer_base) {
            Ok(field) => field,
            Err(response) => return response,
        };
        match crate::util::unix_epoch_secs(now)
            .ok()
            .and_then(|issued| issued.checked_add(expires_in))
        {
            Some(deadline) => Some((field, deadline)),
            None => return token_internal_error_response("token_exchange_deadline", None),
        }
    } else {
        None
    };
    let token_type = if matches!(
        ctx.sender_binding,
        Some(crate::authcode::types::SenderBinding::DPoP { .. })
    ) {
        "DPoP"
    } else {
        "Bearer"
    };
    let authorization_details = if let Some(selection) = &selection {
        Some(selection.decision.authorization_details())
    } else if resolved.grant.is_some() {
        None
    } else {
        subject_meta.authorization_details.clone()
    };

    let token = match state.tokens.issuer.issue_access_token_with_details(
        BearerAccessTokenMint {
            application_grant: application_grant.as_ref(),
            client_id: &ctx.client_id,
            subject: &subject_meta.user_id,
            scope: scope.as_deref(),
            audience: &audience,
            issued_at: now,
            expires_in,
            auth_time_epoch_secs: subject_meta.auth_time_epoch_secs,
            acr: subject_meta.acr.as_deref(),
            amr: subject_meta.amr.as_deref(),
            cnf: ctx.cnf_for_at.as_ref(),
        },
        authorization_details.as_ref(),
    ) {
        Ok(token) => token,
        Err(error) => {
            return token_internal_error_response(
                "token_exchange_access_token_mint",
                Some(error.as_str()),
            );
        }
    };
    let access = AccessToken {
        refresh_grant: None,
        exchange_root: None,
        client_credentials_digest: None,
        token: token.clone(),
        token_type: token_type.to_string(),
        client_id: ctx.client_id.clone(),
        user_id: subject_meta.user_id.clone(),
        scope: scope.clone(),
        expires_in,
        created_at: now,
        cnf: None,
    };
    let refresh_parent = state
        .cfg
        .security_policy
        .retain_refresh_chain()
        .then(|| subject_meta.refresh_parent.clone())
        .flatten();
    if let Err(error) = persist_access_with_meta_async(
        &state.tokens.store,
        access,
        AccessTokenPersistence {
            selected_organization: selection.clone(),
            application_grant,
            audience,
            refresh_parent,
            sender_binding: ctx.sender_binding.clone(),
            authorization_details: authorization_details.clone(),
            exchange_grant: resolved.grant.clone(),
            exchange_subject: subject_meta.clone(),
            auth_time_epoch_secs: subject_meta.auth_time_epoch_secs,
            acr: subject_meta.acr.clone(),
            amr: subject_meta.amr.clone(),
        },
    )
    .await
    {
        return response::token_exchange_commit_error(error);
    }
    if let Err(response) = super::offline_permission::finish_publication(application_guard).await {
        return response;
    }
    if selection.is_some() {
        if let Err(response) = organizations::published(state, &token).await {
            return response;
        }
    }
    token_exchange_success_response(
        &token,
        expires_in,
        scope,
        authorization_details,
        token_type,
        hosted_expires_at,
    )
}

#[cfg(test)]
pub(crate) mod tests;
