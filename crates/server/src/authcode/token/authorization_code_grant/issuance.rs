use super::super::{scope_contains, split_scopes, IdTokenBuildInput, TokenIssuer};
use super::error::TokenGrantError;
use crate::authcode::types::{
    BearerTokenMeta, BearerTokenMetaInput, RefreshTargetContext, RefreshToken, RefreshTokenInput,
    SenderBinding,
};
use crate::end_user_profiles::OidcProfileClaims;
use crate::oidc::{OidcSessionContext, OidcSessionGrantCommit};
use crate::upstream::UpstreamClaimReleasePolicy;
use serde_json::Value;
use std::time::SystemTime;

pub(super) struct GrantIssueContext<'a> {
    pub(super) client_id: &'a str,
    pub(super) user_id: &'a str,
    pub(super) scope: Option<&'a str>,
    pub(super) selected_resource: Option<&'a str>,
    pub(super) authorization_details: Option<&'a Value>,
    pub(super) auth_time_epoch_secs: i64,
    pub(super) acr: Option<&'a str>,
    pub(super) amr: Option<&'a [String]>,
    pub(super) local_authentication: Option<&'a crate::local_credentials::LocalCredentialAuthority>,
    pub(super) auth_session_id: Option<&'a str>,
    pub(super) local_profile: Option<&'a OidcProfileClaims>,
    pub(super) exchange_grant: Option<&'a crate::policy::token_exchange::ExchangeGrant>,
    pub(super) offline_dependency: Option<&'a crate::offline_consent::Dependency>,
    pub(super) application_grant: Option<&'a crate::application_authorization::grant::Grant>,
    pub(super) claim_release_policy: Option<&'a UpstreamClaimReleasePolicy>,
    pub(super) nonce: Option<&'a str>,
}

impl<'a> GrantIssueContext<'a> {
    pub(super) fn from_code(
        code: &'a crate::authcode::types::AuthorizationCode,
        selected_resource: Option<&'a str>,
    ) -> Self {
        Self {
            client_id: &code.client_id,
            user_id: &code.user_id,
            scope: code.scope.as_deref(),
            selected_resource,
            authorization_details: code.authorization_details.as_ref(),
            auth_time_epoch_secs: code.auth_time_epoch_secs,
            acr: code.acr.as_deref(),
            amr: code.amr.as_deref(),
            local_authentication: code.local_authentication.as_ref(),
            auth_session_id: code.auth_session_id.as_deref(),
            local_profile: code.local_profile.as_ref(),
            exchange_grant: code.exchange_grant.as_ref(),
            offline_dependency: code.offline_dependency.as_deref(),
            application_grant: code.application_grant.as_ref(),
            claim_release_policy: code.claim_release_policy.as_ref(),
            nonce: code.nonce.as_deref(),
        }
    }
}

impl TokenIssuer {
    pub(super) fn refresh_token_for_authorization_code_grant(
        &self,
        ctx: &GrantIssueContext<'_>,
        audience: &str,
        issue_refresh_tokens: bool,
        sender_binding: Option<&SenderBinding>,
    ) -> Option<RefreshToken> {
        if !issue_refresh_tokens
            || !scope_contains(ctx.scope, "offline_access")
            || crate::organizations::selection::discovery_scope(ctx.scope)
        {
            return None;
        }

        let mut refresh = RefreshToken::with_ttl(
            RefreshTokenInput {
                scope: ctx.scope.map(str::to_string),
                resource: ctx.selected_resource.map(str::to_string),
                authorization_details: ctx.authorization_details.cloned(),
                auth_time_epoch_secs: ctx.auth_time_epoch_secs,
                acr: ctx.acr.map(str::to_string),
                ..RefreshTokenInput::new(ctx.client_id.to_string(), ctx.user_id.to_string())
            },
            self.refresh_token_ttl_secs,
        );
        refresh.exchange_grant = ctx.exchange_grant.cloned();
        refresh.offline_dependency = ctx.offline_dependency.cloned().map(Box::new);
        if let Some(dep) = ctx.offline_dependency {
            refresh.expires_at = refresh.expires_at.min(dep.deadline()?);
        }
        refresh.application_grant = ctx.application_grant.cloned();
        if let Some(root) = ctx.exchange_grant.and_then(|grant| grant.root()) {
            refresh.expires_at = refresh.expires_at.min(root.expires_at);
        }
        refresh.local_authentication = ctx.local_authentication.cloned();
        refresh.amr = ctx.amr.map(<[String]>::to_vec).or_else(|| {
            ctx.local_authentication
                .map(crate::local_credentials::LocalCredentialAuthority::amr_strings)
        });
        refresh.claim_release_policy = ctx.claim_release_policy.cloned();
        refresh.target_context = Some(RefreshTargetContext {
            version: 1,
            audience: audience.to_string(),
            token_issuer: self.issuer.clone(),
            oidc_issuer: self.oidc.as_ref().map(|cfg| cfg.issuer.clone()),
        });
        refresh.sender_binding = sender_binding.cloned();
        Some(refresh)
    }

    pub(super) fn prepare_oidc_session_commit_for_grant(
        &self,
        openid_requested: bool,
        ctx: &GrantIssueContext<'_>,
    ) -> Result<Option<OidcSessionGrantCommit>, TokenGrantError> {
        if !openid_requested {
            return Ok(None);
        }
        let Some(store) = self.oidc_sessions.as_ref() else {
            return Ok(None);
        };

        let auth_session_id = ctx
            .auth_session_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| server_error("OIDC auth session context is missing"))?;
        let commit = store
            .prepare_authorization_code_grant_commit(
                OidcSessionContext {
                    user_id: ctx.user_id,
                    auth_session_id,
                },
                ctx.client_id,
            )
            .map_err(|err| {
                tracing::error!(
                    error = %err,
                    "OIDC session grant commit preparation failed during token issuance"
                );
                server_error("OIDC session allocation failed")
            })?;

        Ok(Some(commit))
    }

    pub(super) async fn prepare_oidc_session_commit_for_grant_async(
        &self,
        openid_requested: bool,
        ctx: &GrantIssueContext<'_>,
    ) -> Result<Option<OidcSessionGrantCommit>, TokenGrantError> {
        if !openid_requested {
            return Ok(None);
        }
        let Some(store) = self.oidc_sessions.as_ref() else {
            return Ok(None);
        };

        let auth_session_id = ctx
            .auth_session_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| server_error("OIDC auth session context is missing"))?;
        let commit = store
            .prepare_authorization_code_grant_commit_async(
                OidcSessionContext {
                    user_id: ctx.user_id,
                    auth_session_id,
                },
                ctx.client_id,
            )
            .await
            .map_err(|err| {
                tracing::error!(
                    error = %err,
                    "OIDC session grant commit preparation failed during token issuance"
                );
                server_error("OIDC session allocation failed")
            })?;

        Ok(Some(commit))
    }

    pub(super) fn issue_id_token_for_authorization_code_grant(
        &self,
        openid_requested: bool,
        ctx: &GrantIssueContext<'_>,
        session_id: Option<&str>,
        access_token: &str,
        code: &str,
    ) -> Result<Option<String>, TokenGrantError> {
        if !openid_requested {
            return Ok(None);
        }
        let Some(cfg) = self.oidc.as_ref() else {
            return Ok(None);
        };

        Self::build_id_token(
            cfg,
            IdTokenBuildInput {
                client_id: ctx.client_id,
                user_id: ctx.user_id,
                scope: ctx.scope,
                local_profile: ctx.local_profile,
                claim_release_policy: ctx.claim_release_policy,
                session_id,
                nonce: ctx.nonce,
                auth_time_epoch_secs: ctx.auth_time_epoch_secs,
                acr: ctx.acr,
                amr: ctx.amr,
                access_token,
                code,
            },
        )
        .map(Some)
        .map_err(TokenGrantError::from)
    }

    pub(super) async fn issue_id_token_for_authorization_code_grant_async(
        &self,
        openid_requested: bool,
        ctx: &GrantIssueContext<'_>,
        session_id: Option<&str>,
        access_token: &str,
        code: &str,
    ) -> Result<Option<String>, TokenGrantError> {
        if !openid_requested {
            return Ok(None);
        }
        let Some(cfg) = self.oidc.as_ref() else {
            return Ok(None);
        };

        Self::build_id_token_async(
            cfg,
            IdTokenBuildInput {
                client_id: ctx.client_id,
                user_id: ctx.user_id,
                scope: ctx.scope,
                local_profile: ctx.local_profile,
                claim_release_policy: ctx.claim_release_policy,
                session_id,
                nonce: ctx.nonce,
                auth_time_epoch_secs: ctx.auth_time_epoch_secs,
                acr: ctx.acr,
                amr: ctx.amr,
                access_token,
                code,
            },
        )
        .await
        .map(Some)
        .map_err(TokenGrantError::from)
    }
}

pub(super) fn bearer_meta_for_authorization_code_grant(
    ctx: &GrantIssueContext<'_>,
    token_id: String,
    audience: String,
    sender_binding: Option<SenderBinding>,
    issued_at: SystemTime,
    expires_at: SystemTime,
    refresh_parent: Option<String>,
) -> BearerTokenMeta {
    let mut meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id,
        client_id: ctx.client_id.to_string(),
        user_id: ctx.user_id.to_string(),
        granted_scopes: split_scopes(ctx.scope),
        audience,
        sender_binding,
        authorization_details: ctx.authorization_details.cloned(),
        auth_time_epoch_secs: Some(ctx.auth_time_epoch_secs),
        acr: ctx.acr.map(str::to_string),
        issued_at,
        expires_at,
        refresh_parent,
    });
    meta.offline_dependency = ctx.offline_dependency.cloned().map(Box::new);
    meta.application_grant = ctx.application_grant.cloned();
    meta.exchange_grant = ctx
        .exchange_grant
        .map(|grant| grant.attenuate(&meta.granted_scopes));
    meta.local_authentication = ctx.local_authentication.cloned();
    meta.amr = ctx.amr.map(<[String]>::to_vec).or_else(|| {
        ctx.local_authentication
            .map(crate::local_credentials::LocalCredentialAuthority::amr_strings)
    });
    meta.claim_release_policy = ctx.claim_release_policy.cloned();
    meta
}

fn server_error(description: impl Into<String>) -> TokenGrantError {
    TokenGrantError::server(description)
}
