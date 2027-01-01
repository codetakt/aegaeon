use super::{AuthSession, UpstreamLogoutSession};
#[cfg(test)]
use crate::config::RuntimeStateNamespace;
use crate::upstream::{UpstreamClaimReleasePolicy, UpstreamLogoutRecoveryPolicy};
#[cfg(test)]
use aegaeon_crypto::hash::Sha256Hasher;
#[cfg(test)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
#[derive(Clone)]
pub(super) struct RedisAuthSessionKeyspace {
    prefix: Arc<str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredAuthSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) origin: Option<super::AuthenticationOrigin>,
    pub(super) user_id: String,
    pub(super) created_at_epoch_secs: u64,
    pub(super) auth_time_epoch_secs: u64,
    pub(super) expires_at_epoch_secs: u64,
    pub(super) acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) upstream_owner: Option<super::UpstreamOwner>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) original_authentication:
        Option<crate::organizations::authentication::OriginalAuthentication>,
    #[serde(
        deserialize_with = "crate::local_credentials::LocalCredentialAuthority::deserialize_dependency"
    )]
    pub(super) local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    pub(super) claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub(super) upstream_logout: Option<StoredUpstreamLogoutSession>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredUpstreamLogoutSession {
    issuer: String,
    end_session_endpoint: Option<String>,
    back_channel: bool,
    session_hint_claim: Option<String>,
    session_hint_value: Option<String>,
    recovery_policy: String,
    team_id: Option<String>,
    tenant_id: Option<String>,
    environment_id: Option<String>,
    connection_id: Option<String>,
}

fn parse_optional_uuid(value: Option<&str>) -> Option<Option<uuid::Uuid>> {
    match value {
        Some(raw) => uuid::Uuid::parse_str(raw).ok().map(Some),
        None => Some(None),
    }
}

fn optional_uuid_to_string(value: Option<uuid::Uuid>) -> Option<String> {
    value.map(|id| id.to_string())
}

#[cfg(test)]
impl RedisAuthSessionKeyspace {
    pub(super) fn from_runtime_namespace(namespace: &RuntimeStateNamespace) -> Self {
        Self::from_prefix(namespace.redis_prefix("auth-session", "v2"))
    }

    fn from_prefix(prefix: impl Into<Arc<str>>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    #[cfg(test)]
    pub(super) fn from_test_prefix(prefix: impl Into<Arc<str>>) -> Self {
        Self::from_prefix(prefix)
    }

    #[cfg(test)]
    pub(super) fn prefix(&self) -> &str {
        &self.prefix
    }

    pub(super) fn session_key(&self, sid: &str) -> String {
        format!("{}:session:{sid}", self.prefix)
    }

    pub(super) fn session_key_prefix(&self) -> String {
        format!("{}:session:", self.prefix)
    }

    pub(super) fn sid_user_key(&self, sid: &str) -> String {
        format!("{}:sid-user:{sid}", self.prefix)
    }

    pub(super) fn sid_user_key_prefix(&self) -> String {
        format!("{}:sid-user:", self.prefix)
    }

    pub(super) fn user_sessions_key(&self, user_id: &str) -> String {
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"aegaeon:auth-session:user:v2");
        hasher.update(&(user_id.len() as u64).to_be_bytes());
        hasher.update(user_id.as_bytes());
        format!(
            "{}:user:{}",
            self.prefix,
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        )
    }

    pub(super) fn all_sessions_key(&self) -> String {
        format!("{}:sessions", self.prefix)
    }

    pub(super) fn expiries_key(&self) -> String {
        format!("{}:expiries", self.prefix)
    }
}

impl StoredUpstreamLogoutSession {
    fn from_session(session: &UpstreamLogoutSession) -> Self {
        Self {
            issuer: session.issuer.clone(),
            end_session_endpoint: session.end_session_endpoint.clone(),
            back_channel: session.back_channel,
            session_hint_claim: session.session_hint_claim.clone(),
            session_hint_value: session.session_hint_value.clone(),
            recovery_policy: session.recovery_policy.as_str().to_string(),
            team_id: optional_uuid_to_string(session.team_id),
            tenant_id: optional_uuid_to_string(session.tenant_id),
            environment_id: optional_uuid_to_string(session.environment_id),
            connection_id: optional_uuid_to_string(session.connection_id),
        }
    }

    fn to_session(&self) -> Option<UpstreamLogoutSession> {
        Some(UpstreamLogoutSession {
            issuer: self.issuer.clone(),
            end_session_endpoint: self.end_session_endpoint.clone(),
            back_channel: self.back_channel,
            session_hint_claim: self.session_hint_claim.clone(),
            session_hint_value: self.session_hint_value.clone(),
            recovery_policy: UpstreamLogoutRecoveryPolicy::parse(&self.recovery_policy).ok()?,
            team_id: parse_optional_uuid(self.team_id.as_deref())?,
            tenant_id: parse_optional_uuid(self.tenant_id.as_deref())?,
            environment_id: parse_optional_uuid(self.environment_id.as_deref())?,
            connection_id: parse_optional_uuid(self.connection_id.as_deref())?,
        })
    }
}

impl StoredAuthSession {
    pub(super) fn from_session(session: &AuthSession) -> Self {
        Self {
            user_id: session.user_id.clone(),
            created_at_epoch_secs: session.created_at_epoch_secs,
            auth_time_epoch_secs: session.auth_time_epoch_secs,
            expires_at_epoch_secs: session.expires_at_epoch_secs,
            acr: session.acr.clone(),
            amr: session.amr.clone(),
            origin: session.origin,
            upstream_owner: session.upstream_owner.clone(),
            original_authentication: session.original_authentication.clone(),
            local_authentication: session.local_authentication.clone(),
            claim_release_policy: session.claim_release_policy.clone(),
            upstream_logout: session
                .upstream_logout
                .as_ref()
                .map(StoredUpstreamLogoutSession::from_session),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn to_session_strict(&self) -> Option<AuthSession> {
        if self.origin == Some(super::AuthenticationOrigin::Local)
            && self.local_authentication.is_none()
        {
            return None;
        }
        self.to_session_inner()
    }

    #[cfg(test)]
    pub(super) fn to_session(&self) -> Option<AuthSession> {
        #[cfg(not(test))]
        {
            self.to_session_strict()
        }
        #[cfg(test)]
        {
            self.to_session_inner()
        }
    }

    pub(super) fn to_session_inner(&self) -> Option<AuthSession> {
        if self.upstream_owner.as_ref().is_some_and(|owner| {
            self.original_authentication.is_some()
                || self.local_authentication.is_some()
                || !owner.matches_session(self.origin, &self.user_id)
        }) {
            return None;
        }
        if self.local_authentication.as_ref().is_some_and(|local| {
            self.origin != Some(super::AuthenticationOrigin::Local)
                || self.original_authentication.is_some()
                || self.upstream_logout.is_some()
                || self.claim_release_policy.is_some()
                || !local.matches_subject(&self.user_id)
        }) {
            return None;
        }
        if let Some(evidence) = &self.original_authentication {
            if !evidence.matches_session(
                &self.user_id,
                i64::try_from(self.auth_time_epoch_secs).ok()?,
                i64::try_from(self.created_at_epoch_secs).ok()?,
            ) {
                return None;
            }
        }
        let amr = match (
            &self.local_authentication,
            &self.original_authentication,
            &self.amr,
        ) {
            (Some(local), _, None) => Some(local.amr_strings()),
            (Some(local), _, Some(amr)) if *amr == local.amr_strings() => Some(amr.clone()),
            (Some(_), _, Some(_)) => return None,
            (None, Some(orig), None) => orig.amr.clone(),
            (None, Some(orig), Some(amr)) if orig.amr.as_ref() == Some(amr) => Some(amr.clone()),
            (None, Some(_), Some(_)) => return None,
            (None, None, amr) => amr.clone(),
        };
        let upstream_logout = match &self.upstream_logout {
            Some(session) => Some(session.to_session()?),
            None => None,
        };
        Some(AuthSession {
            user_id: self.user_id.clone(),
            created_at_epoch_secs: self.created_at_epoch_secs,
            auth_time_epoch_secs: self.auth_time_epoch_secs,
            expires_at_epoch_secs: self.expires_at_epoch_secs,
            acr: self.acr.clone(),
            amr,
            origin: self.origin,
            upstream_owner: self.upstream_owner.clone(),
            original_authentication: self.original_authentication.clone(),
            local_authentication: self.local_authentication.clone(),
            claim_release_policy: self.claim_release_policy.clone(),
            upstream_logout,
        })
    }

    pub(super) fn session_is_live(&self, now_epoch_secs: u64) -> bool {
        // Before origin was recorded, only upstream-specific fields distinguished
        // federation from password authentication. An ambiguous cookie must sign in again.
        self.expires_at_epoch_secs > now_epoch_secs
            && (self.origin.is_some()
                || self.original_authentication.is_some()
                || self.claim_release_policy.is_some()
                || self.upstream_logout.is_some())
    }
}
