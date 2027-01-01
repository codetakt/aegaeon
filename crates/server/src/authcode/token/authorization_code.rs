use super::{
    scope_contains, unix_epoch_secs_i64, validate_optional_resource_indicator, TokenIssuer,
};
use crate::authcode::code_store::StoreCodeError;
use crate::authcode::store::AuthorizationCodeOneTimeInputCommit;
use crate::authcode::types::{AuthorizationCode, AuthorizationCodeInput, AuthorizationRequest};
use crate::end_user_profiles::OidcProfileClaims;
use crate::policy::token_exchange::ExchangeGrant;
use crate::upstream::UpstreamClaimReleasePolicy;
use std::time::SystemTime;
use thiserror::Error;

pub struct AuthorizationCodeIssueInput {
    pub local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    pub(crate) organization_approval: Option<crate::organizations::consent::Consent>,
    pub(crate) offline_dependency: Option<Box<crate::offline_consent::Dependency>>,
    pub application_grant: Option<crate::application_authorization::grant::Grant>,
    pub req: AuthorizationRequest,
    pub user_id: String,
    pub pkce_required: bool,
    pub auth_time_epoch_secs: i64,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
    pub auth_session_id: Option<String>,
    pub local_profile: Option<OidcProfileClaims>,
    pub claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    /// Trusted client-registration scopes captured before code creation.
    /// An absent ceiling grants no target-exchange authority.
    pub exchange_scope_ceiling: Vec<String>,
    /// Absolute cutoff from the matched, live server-side invitation flow.
    pub(crate) hosted_invitation_deadline: Option<SystemTime>,
}

impl AuthorizationCodeIssueInput {
    #[must_use]
    pub fn new(
        req: AuthorizationRequest,
        user_id: String,
        pkce_required: bool,
        auth_time_epoch_secs: i64,
    ) -> Self {
        Self {
            organization_approval: None,
            req,
            user_id,
            pkce_required,
            auth_time_epoch_secs,
            acr: None,
            amr: None,
            local_authentication: None,
            auth_session_id: None,
            local_profile: None,
            claim_release_policy: None,
            offline_dependency: None,
            application_grant: None,
            exchange_scope_ceiling: Vec::new(),
            hosted_invitation_deadline: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum AuthorizationCodeIssueError {
    #[error("offline approval is no longer current")]
    OfflineApprovalInactive,
    #[error("offline consent authority unavailable")]
    OfflineAuthorityUnavailable,

    #[error("invalid discovery scope combination")]
    InvalidDiscoveryScope,
    #[error("invalid organization authorization approval")]
    InvalidOrganizationApproval,
    #[error("invalid_target: {0}")]
    InvalidTarget(String),

    #[error("auth session context is required when requesting the openid scope")]
    OpenIdAuthSessionRequired,

    #[error("nonce is required when requesting the openid scope")]
    NonceRequired,

    #[error("openid scope is not enabled for this server")]
    OpenIdDisabled,

    #[error("PKCE required")]
    PkceRequired,

    #[error("invalid PKCE code_challenge syntax")]
    InvalidPkceChallenge,

    #[error("PKCE required (S256)")]
    PkceS256Required,

    /// Retained for source compatibility; normal issuance no longer emits this variant.
    #[error("State already used")]
    StateUsed,

    /// Retained for source compatibility; normal issuance no longer emits this variant.
    #[error("Nonce already used")]
    NonceUsed,

    #[error("Authorization code already exists")]
    CodeCollision,

    #[error("Authorization code is already expired")]
    CodeExpired,

    #[error("Pushed authorization request is missing or already consumed")]
    PushedAuthorizationRequestMissing,

    #[error("Request Object jti already used")]
    RequestObjectJtiReplay,

    #[error("authorization code store unavailable: {0}")]
    StoreUnavailable(String),

    #[error("system clock is before the UNIX epoch")]
    ClockBeforeUnixEpoch,
}

impl AuthorizationCodeIssueError {
    fn from_store(error: StoreCodeError) -> Self {
        match error {
            StoreCodeError::OfflineAuthorityUnavailable => Self::OfflineAuthorityUnavailable,
            StoreCodeError::OfflineApprovalInactive => Self::OfflineApprovalInactive,
            StoreCodeError::CodeCollision => Self::CodeCollision,
            StoreCodeError::Expired => Self::CodeExpired,
            StoreCodeError::PushedAuthorizationRequestMissing => {
                Self::PushedAuthorizationRequestMissing
            }
            StoreCodeError::RequestObjectJtiReplay => Self::RequestObjectJtiReplay,
            StoreCodeError::Storage(error) => Self::StoreUnavailable(error.to_string()),
        }
    }
}

fn validate_discovery_input(
    input: &AuthorizationCodeIssueInput,
) -> Result<(), AuthorizationCodeIssueError> {
    let req = &input.req;
    let discovery = crate::organizations::selection::discovery_scope(req.scope.as_deref());
    if !crate::organizations::selection::valid_discovery_scope_composition(req.scope.as_deref()) {
        return Err(AuthorizationCodeIssueError::InvalidDiscoveryScope);
    }
    if discovery
        && (req.authorization_details.is_some()
            || input.organization_approval.is_some()
            || input.application_grant.is_some()
            || input.offline_dependency.is_some()
            || req.resource.is_none()
            || req.dpop_jkt.is_none()
            || req.code_challenge.is_none())
    {
        return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval);
    }

    Ok(())
}

#[cfg(test)]
mod discovery_input_tests;

impl TokenIssuer {
    /// Issue authorization code with an explicit PKCE requirement decision.
    ///
    /// When `pkce_required` is false, PKCE is optional but (if present) must use `S256`.
    ///
    /// # Errors
    ///
    /// Returns an error when the request asks for `openid` while OIDC is disabled, omits a
    /// required nonce, violates PKCE policy, or carries an invalid resource indicator.
    pub fn issue_authorization_code_with_pkce_required(
        &self,
        req: AuthorizationRequest,
        user_id: String,
        pkce_required: bool,
        auth_time_epoch_secs: i64,
        acr: Option<String>,
    ) -> Result<(String, Option<String>), String> {
        self.issue_authorization_code_with_local_profile_typed(AuthorizationCodeIssueInput {
            acr,
            ..AuthorizationCodeIssueInput::new(req, user_id, pkce_required, auth_time_epoch_secs)
        })
        .map_err(|error| error.to_string())
    }

    /// Issue an authorization code while snapshotting optional local OIDC profile state.
    ///
    /// # Errors
    ///
    /// Returns an error when the request asks for `openid` while OIDC is disabled, omits a
    /// required nonce, violates PKCE policy, or carries an invalid resource indicator.
    pub fn issue_authorization_code_with_local_profile(
        &self,
        input: AuthorizationCodeIssueInput,
    ) -> Result<(String, Option<String>), String> {
        self.issue_authorization_code_with_local_profile_typed(input)
            .map_err(|error| error.to_string())
    }

    fn issue_authorization_code_with_local_profile_typed(
        &self,
        input: AuthorizationCodeIssueInput,
    ) -> Result<(String, Option<String>), AuthorizationCodeIssueError> {
        let (code, redirect_uri) = self.prepare_authorization_code_issue(input)?;
        let code_str = self
            .code_store
            .store_code_typed(code)
            .map_err(AuthorizationCodeIssueError::from_store)?;

        Ok((code_str, redirect_uri))
    }

    /// Issue an authorization code while snapshotting optional local OIDC profile state,
    /// storing the code on the blocking worker pool.
    ///
    /// # Errors
    ///
    /// Returns an error when request validation fails or the authorization-code store is
    /// unavailable.
    pub async fn issue_authorization_code_with_local_profile_async(
        &self,
        input: AuthorizationCodeIssueInput,
    ) -> Result<(String, Option<String>), String> {
        self.issue_authorization_code_with_local_profile_typed_async(input)
            .await
            .map_err(|error| error.to_string())
    }

    async fn issue_authorization_code_with_local_profile_typed_async(
        &self,
        input: AuthorizationCodeIssueInput,
    ) -> Result<(String, Option<String>), AuthorizationCodeIssueError> {
        let (code, redirect_uri) = self.prepare_authorization_code_issue(input)?;
        let code_str = self
            .code_store
            .store_code_typed_async(code)
            .await
            .map_err(AuthorizationCodeIssueError::from_store)?;

        Ok((code_str, redirect_uri))
    }

    pub(crate) async fn issue_authorization_code_with_local_profile_and_one_time_inputs_async(
        &self,
        input: AuthorizationCodeIssueInput,
        one_time_inputs: AuthorizationCodeOneTimeInputCommit,
        browser: crate::web::OfflineBrowser<'_>,
    ) -> Result<(String, Option<String>), AuthorizationCodeIssueError> {
        let (code, redirect_uri) = self.prepare_authorization_code_issue(input)?;
        let code_str = self
            .code_store
            .store_code_with_one_time_inputs_typed_async(code, one_time_inputs, browser)
            .await
            .map_err(AuthorizationCodeIssueError::from_store)?;

        Ok((code_str, redirect_uri))
    }

    fn prepare_authorization_code_issue(
        &self,
        input: AuthorizationCodeIssueInput,
    ) -> Result<(AuthorizationCode, Option<String>), AuthorizationCodeIssueError> {
        validate_discovery_input(&input)?;
        let AuthorizationCodeIssueInput {
            organization_approval,
            req,
            user_id,
            pkce_required,
            auth_time_epoch_secs,
            acr,
            amr,
            local_authentication,
            auth_session_id,
            local_profile,
            claim_release_policy,
            application_grant,
            offline_dependency,
            exchange_scope_ceiling,
            hosted_invitation_deadline,
        } = input;

        let resource = validate_optional_resource_indicator(req.resource.as_deref())
            .map_err(AuthorizationCodeIssueError::InvalidTarget)?;

        let openid_requested = scope_contains(req.scope.as_deref(), "openid");
        if openid_requested {
            match self.oidc.as_ref() {
                Some(cfg) => {
                    if auth_session_id
                        .as_deref()
                        .is_none_or(|value| value.trim().is_empty())
                    {
                        return Err(AuthorizationCodeIssueError::OpenIdAuthSessionRequired);
                    }
                    if cfg.require_nonce
                        && req
                            .nonce
                            .as_ref()
                            .is_none_or(|nonce| nonce.trim().is_empty())
                    {
                        return Err(AuthorizationCodeIssueError::NonceRequired);
                    }
                }
                None => {
                    return Err(AuthorizationCodeIssueError::OpenIdDisabled);
                }
            }
        }

        validate_pkce(&req, pkce_required)?;

        let audience = self
            .access_token_audience(&req.client_id, req.scope.as_deref(), resource.as_deref())
            .map_err(|description| {
                AuthorizationCodeIssueError::InvalidTarget(description.into())
            })?;
        let redirect_uri = req.redirect_uri.clone();
        let mut code = AuthorizationCode::new_with_ttl(
            AuthorizationCodeInput {
                dpop_jkt: req.dpop_jkt,
                resource,
                authorization_details: req.authorization_details,
                scope: req.scope,
                state: req.state,
                nonce: req.nonce,
                auth_time_epoch_secs,
                acr,
                local_authentication,
                auth_session_id,
                local_profile,
                claim_release_policy,
                code_challenge: req.code_challenge,
                code_challenge_method: req.code_challenge_method,
                ..AuthorizationCodeInput::new(req.client_id, user_id, redirect_uri)
            },
            self.authorization_code_ttl_secs,
        );

        if code.amr.is_none() {
            code.amr = amr;
        } else if let Some(explicit_amr) = amr {
            if code.amr.as_ref() != Some(&explicit_amr) {
                return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval);
            }
        }
        code.exchange_grant =
            self.capture_code_exchange_authority(&code, &audience, &exchange_scope_ceiling);
        Self::apply_hosted_invitation_deadline(
            &mut code,
            hosted_invitation_deadline,
            application_grant.is_some(),
            organization_approval.is_some(),
        )?;
        attach_organization_approval(&mut code, organization_approval.as_ref())?;
        if let Some(dep) = offline_dependency {
            attach_offline_approval(&mut code, dep, &audience)?;
        }
        code.application_grant = application_grant;
        let redirect_uri = code.redirect_uri.clone();
        Ok((code, redirect_uri))
    }

    fn apply_hosted_invitation_deadline(
        code: &mut AuthorizationCode,
        hosted_invitation_deadline: Option<SystemTime>,
        has_application_grant: bool,
        has_organization_approval: bool,
    ) -> Result<(), AuthorizationCodeIssueError> {
        let Some(deadline) = hosted_invitation_deadline else {
            return Ok(());
        };
        let unavailable = || {
            AuthorizationCodeIssueError::InvalidTarget("hosted invitation grant unavailable".into())
        };
        if deadline <= SystemTime::now()
            || has_application_grant
            || has_organization_approval
            || code.authorization_details.is_some()
        {
            return Err(unavailable());
        }
        let grant = code.exchange_grant.as_mut().ok_or_else(unavailable)?;
        if !grant.restrict_hosted_invitation(deadline) {
            return Err(unavailable());
        }
        code.expires_at = code.expires_at.min(deadline);
        Ok(())
    }

    fn capture_code_exchange_authority(
        &self,
        code: &AuthorizationCode,
        audience: &str,
        client_scope_ceiling: &[String],
    ) -> Option<ExchangeGrant> {
        if crate::organizations::selection::discovery_scope(code.scope.as_deref()) {
            return None;
        }
        let captured = self.issuer.as_deref().and_then(|issuer| {
            self.exchange_policy.capture(
                issuer,
                &code.client_id,
                &code.user_id,
                audience,
                &super::split_scopes(code.scope.as_deref()),
                client_scope_ceiling,
            )
        });
        let horizon = self
            .authorization_code_ttl_secs
            .checked_add(self.refresh_token_ttl_secs)
            .and_then(|seconds| seconds.checked_add(self.access_token_ttl_secs))
            .and_then(|seconds| {
                SystemTime::now().checked_add(std::time::Duration::from_secs(seconds))
            });
        captured.and_then(|grant| horizon.map(|deadline| grant.with_lineage_deadline(deadline)))
    }

    /// Issue authorization code (strict mode): PKCE is always required.
    ///
    /// # Errors
    ///
    /// Returns an error when PKCE enforcement or request validation fails.
    pub fn issue_authorization_code(
        &self,
        req: AuthorizationRequest,
        user_id: String,
    ) -> Result<(String, Option<String>), String> {
        let now_epoch_secs = unix_epoch_secs_i64(SystemTime::now())
            .map_err(|_| AuthorizationCodeIssueError::ClockBeforeUnixEpoch.to_string())?;
        self.issue_authorization_code_with_pkce_required(req, user_id, true, now_epoch_secs, None)
    }
}

fn validate_pkce(
    req: &AuthorizationRequest,
    required: bool,
) -> Result<(), AuthorizationCodeIssueError> {
    match (
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        (Some(challenge), Some(method)) => {
            if method != "S256" {
                return Err(AuthorizationCodeIssueError::PkceS256Required);
            }
            if !crate::util::valid_pkce_challenge(challenge) {
                return Err(AuthorizationCodeIssueError::InvalidPkceChallenge);
            }
            Ok(())
        }
        (None, None) if !required => Ok(()),
        // Missing one PKCE parameter would default to the forbidden plain method.
        _ => Err(AuthorizationCodeIssueError::PkceRequired),
    }
}

fn attach_offline_approval(
    code: &mut AuthorizationCode,
    dep: Box<crate::offline_consent::Dependency>,
    audience: &str,
) -> Result<(), AuthorizationCodeIssueError> {
    if code.dpop_jkt.as_ref() != Some(&dep.sender)
        || code.client_id != dep.client_id
        || code.user_id != dep.subject
        || code.code_challenge_method.as_deref() != Some("S256")
        || code.code_challenge.is_none()
        || !scope_contains(code.scope.as_deref(), "offline_access")
        || audience != dep.binding.target.resource
    {
        return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval);
    }
    let deadline = dep
        .deadline()
        .filter(|d| *d > SystemTime::now())
        .ok_or(AuthorizationCodeIssueError::CodeExpired)?;
    code.expires_at = code.expires_at.min(deadline);
    code.storage_version = 4;
    code.offline_dependency = Some(dep);
    Ok(())
}

fn attach_organization_approval(
    code: &mut AuthorizationCode,
    organization_approval: Option<&crate::organizations::consent::Consent>,
) -> Result<(), AuthorizationCodeIssueError> {
    if let Some(details) = code
        .authorization_details
        .as_ref()
        .filter(|d| crate::organizations::selection::requested(d))
    {
        let request = crate::organizations::selection::SelectionRequest::parse(details)
            .map_err(|_| AuthorizationCodeIssueError::InvalidOrganizationApproval)?;
        let approval = organization_approval
            .ok_or(AuthorizationCodeIssueError::InvalidOrganizationApproval)?;
        let resolved = serde_json::json!([approval.request]);
        if !request.permits(&resolved) {
            return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval);
        }
        // The admitted input / signed Request Object remains immutable. Only the
        // effective, server-approved code grant becomes the explicit resolution.
        code.authorization_details = Some(resolved);
    }
    match (code.authorization_details.as_ref(), organization_approval) {
        (None, None) => {}
        (Some(details), Some(approval)) => {
            let grant = code
                .exchange_grant
                .as_mut()
                .ok_or(AuthorizationCodeIssueError::InvalidOrganizationApproval)?;
            if approval.auth_time != code.auth_time_epoch_secs
                || code.dpop_jkt.as_ref().map(|j| j.as_str()) != Some(approval.dpop_jkt.as_str())
                || !scope_contains(code.scope.as_deref(), "offline_access")
            {
                return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval);
            }
            grant
                .bind_organization_approval(approval, details)
                .map_err(|_| AuthorizationCodeIssueError::InvalidOrganizationApproval)?;
        }
        _ => return Err(AuthorizationCodeIssueError::InvalidOrganizationApproval),
    }
    Ok(())
}
