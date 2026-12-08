use super::{generate_secure_random, system_time_after_secs};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;

use crate::upstream::UpstreamClaimReleasePolicy;

/// Access token using Bearer (RFC 6750 / mTLS) or DPoP (RFC 9449).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessToken {
    /// Internal online refresh-grant decision; never a public JWT claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_grant: Option<super::RefreshGrantRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_credentials_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_root: Option<crate::policy::token_exchange::ExchangeRoot>,
    pub token: String,
    pub token_type: String,
    pub client_id: String,
    pub user_id: String,
    pub scope: Option<String>,
    pub expires_in: u64,
    pub created_at: SystemTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
}

/// Binding between an access token and its sender (DPoP/mTLS)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SenderBinding {
    DPoP { jkt: String },
    Mtls { fingerprint: String },
}

/// RFC 9068 §3.1: Confirmation method claim (`cnf`) for JWT access tokens.
///
/// `DPoP` uses `jkt` (JWK Thumbprint), mTLS uses `x5t#S256` (X.509 SHA-256 thumbprint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum CnfClaim {
    /// `DPoP`: `"cnf": {"jkt": "<thumbprint>"}`
    Jkt(String),
    /// mTLS: `"cnf": {"x5t#S256": "<thumbprint>"}`
    X5tS256(String),
}

/// Metadata tracked for bearer token enforcement
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BearerTokenMeta {
    /// Private credential dependency; never a public JWT claim.
    #[serde(
        deserialize_with = "crate::local_credentials::LocalCredentialAuthority::deserialize_dependency"
    )]
    pub local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    /// Private selected authority; absent legacy metadata never infers a grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) selected_organization: Option<crate::organizations::selected::SelectedAuthority>,
    /// Internal online refresh-grant decision; never a public JWT claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_grant: Option<super::RefreshGrantRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_credentials_grant: Option<crate::policy::client_credentials::ClientCredentialsGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_dependency: Option<Box<crate::offline_consent::Dependency>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_grant: Option<crate::application_authorization::grant::Grant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_grant: Option<crate::policy::token_exchange::ExchangeGrant>,
    pub token_id: String,
    pub client_id: String,
    pub user_id: String,
    pub granted_scopes: Vec<String>,
    pub audience: String,
    pub sender_binding: Option<SenderBinding>,
    /// RFC 9396 Rich Authorization Requests (`authorization_details`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<Value>,
    /// OIDC `auth_time` (seconds since Unix epoch) for the authorization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time_epoch_secs: Option<i64>,
    /// Authentication Context Class Reference satisfied for this token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_parent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BearerTokenMetaInput {
    pub token_id: String,
    pub client_id: String,
    pub user_id: String,
    pub granted_scopes: Vec<String>,
    pub audience: String,
    pub sender_binding: Option<SenderBinding>,
    pub authorization_details: Option<Value>,
    pub auth_time_epoch_secs: Option<i64>,
    pub acr: Option<String>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub refresh_parent: Option<String>,
}

impl BearerTokenMeta {
    #[must_use]
    pub fn new(input: BearerTokenMetaInput) -> Self {
        Self {
            local_authentication: None,
            selected_organization: None,
            token_id: input.token_id,
            refresh_grant: None,
            exchange_grant: None,
            client_credentials_grant: None,
            offline_dependency: None,
            application_grant: None,
            client_id: input.client_id,
            user_id: input.user_id,
            granted_scopes: input.granted_scopes,
            audience: input.audience,
            sender_binding: input.sender_binding,
            authorization_details: input.authorization_details,
            auth_time_epoch_secs: input.auth_time_epoch_secs,
            acr: input.acr,
            claim_release_policy: None,
            issued_at: input.issued_at,
            expires_at: input.expires_at,
            refresh_parent: input.refresh_parent,
        }
    }
}

impl AccessToken {
    /// RFC 9449 section 5: describe the confirmation actually minted into the token.
    pub(crate) const fn type_for_confirmation(cnf: Option<&CnfClaim>) -> &'static str {
        if matches!(cnf, Some(CnfClaim::Jkt(_))) {
            "DPoP"
        } else {
            "Bearer"
        }
    }

    #[must_use]
    pub fn new(client_id: String, user_id: String, scope: Option<String>, expires_in: u64) -> Self {
        Self {
            token: generate_secure_random(32),
            refresh_grant: None,
            exchange_root: None,
            client_credentials_digest: None,
            token_type: "Bearer".to_string(),
            client_id,
            user_id,
            scope,
            expires_in,
            created_at: SystemTime::now(),
            cnf: None,
        }
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        match system_time_after_secs(self.created_at, self.expires_in) {
            Some(expiry) => SystemTime::now() >= expiry,
            None => true,
        }
    }
}
