use super::{generate_secure_random, system_time_after_secs, SenderBinding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;

use crate::upstream::UpstreamClaimReleasePolicy;

/// Inputs and result of the single-target selection at grant issuance.
/// Missing historical context must not be inferred from the current issuer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshTargetContext {
    pub version: u32,
    pub audience: String,
    pub token_issuer: Option<String>,
    pub oidc_issuer: Option<String>,
}

/// Refresh Token with rotation tracking (RFC 9700)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshToken {
    #[serde(
        deserialize_with = "crate::local_credentials::LocalCredentialAuthority::deserialize_dependency"
    )]
    pub local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_grant: Option<super::RefreshGrantRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_dependency: Option<Box<crate::offline_consent::Dependency>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_grant: Option<crate::application_authorization::grant::Grant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_grant: Option<crate::policy::token_exchange::ExchangeGrant>,
    pub token: String,
    pub client_id: String,
    pub user_id: String,
    pub scope: Option<String>,
    /// RFC 8707 Resource Indicators: the resource(s) associated with the grant (single value).
    pub resource: Option<String>,
    /// Resolved target, separate from the optional requested resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_context: Option<RefreshTargetContext>,
    /// Sender binding (DPoP/mTLS) captured at issuance time.
    pub sender_binding: Option<SenderBinding>,
    /// RFC 9396 Rich Authorization Requests (`authorization_details`).
    pub authorization_details: Option<Value>,
    /// OIDC `auth_time` (seconds since Unix epoch) for the grant.
    pub auth_time_epoch_secs: i64,
    /// Authentication Context Class Reference satisfied for this grant.
    pub acr: Option<String>,
    pub claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub expires_at: SystemTime,
    pub rotated: bool,
    pub rotation_count: u32,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenInput {
    pub client_id: String,
    pub user_id: String,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub authorization_details: Option<Value>,
    pub auth_time_epoch_secs: i64,
    pub acr: Option<String>,
}

impl RefreshTokenInput {
    #[must_use]
    pub fn new(client_id: String, user_id: String) -> Self {
        Self {
            client_id,
            user_id,
            scope: None,
            resource: None,
            authorization_details: None,
            auth_time_epoch_secs: 0,
            acr: None,
        }
    }
}

impl RefreshToken {
    /// Default refresh token lifetime (24 hours).
    const DEFAULT_TTL_SECS: u64 = 86400;

    #[must_use]
    pub fn new(input: RefreshTokenInput) -> Self {
        Self::with_ttl(input, Self::DEFAULT_TTL_SECS)
    }

    #[must_use]
    pub fn with_ttl(input: RefreshTokenInput, ttl_secs: u64) -> Self {
        let now = SystemTime::now();
        Self {
            local_authentication: None,
            token: generate_secure_random(32),
            refresh_grant: None,
            client_id: input.client_id,
            user_id: input.user_id,
            scope: input.scope,
            resource: input.resource,
            target_context: None,
            exchange_grant: None,
            offline_dependency: None,
            application_grant: None,
            sender_binding: None,
            authorization_details: input.authorization_details,
            auth_time_epoch_secs: input.auth_time_epoch_secs,
            acr: input.acr,
            claim_release_policy: None,
            expires_at: system_time_after_secs(now, ttl_secs).unwrap_or(now),
            rotated: false,
            rotation_count: 0,
        }
    }

    #[must_use]
    pub fn rotate(&mut self) -> RefreshToken {
        self.rotated = true;
        let mut new_token = RefreshToken::with_ttl(
            RefreshTokenInput {
                scope: self.scope.clone(),
                resource: self.resource.clone(),
                authorization_details: self.authorization_details.clone(),
                auth_time_epoch_secs: self.auth_time_epoch_secs,
                acr: self.acr.clone(),
                ..RefreshTokenInput::new(self.client_id.clone(), self.user_id.clone())
            },
            0,
        );
        new_token.expires_at = self.expires_at;
        new_token
            .local_authentication
            .clone_from(&self.local_authentication);
        new_token
            .offline_dependency
            .clone_from(&self.offline_dependency);
        new_token.refresh_grant.clone_from(&self.refresh_grant);
        new_token.sender_binding.clone_from(&self.sender_binding);
        new_token.target_context.clone_from(&self.target_context);
        new_token.exchange_grant.clone_from(&self.exchange_grant);
        new_token
            .application_grant
            .clone_from(&self.application_grant);
        new_token
            .claim_release_policy
            .clone_from(&self.claim_release_policy);
        new_token.rotation_count = self.rotation_count.saturating_add(1);
        new_token
    }
}
