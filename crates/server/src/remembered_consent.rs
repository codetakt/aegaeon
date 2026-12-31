//! Durable decisions made by a user at an issuer consent screen.
//! The caller establishes current identity, registration, policy and resource
//! authority. None of these records authenticates a user or issues a grant.
mod store;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub use store::{
    get, get_with_policy, list, list_with_policy, lock_live, lock_live_for_origin,
    lock_live_for_origin_with_policy, remember, remember_with_origin, revoke, Approval,
    ApprovalPage, Decision, OriginBinding, OriginKind, Overview,
};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationAuthority {
    pub organization_id: Uuid,
    pub rar_audience: String,
    pub domain_id: Uuid,
    pub domain_incarnation: Uuid,
    pub domain_revision: i64,
    pub client_binding_id: Uuid,
    pub client_binding_revision: i64,
    pub organization_generation: i64,
    pub membership_incarnation: Uuid,
    pub membership_generation: i64,
    pub role_versions: BTreeMap<String, i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "grant_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Grant {
    OidcOffline,
    OrganizationOffline {
        organization: OrganizationAuthority,
    },
    OrganizationOnline {
        organization: OrganizationAuthority,
        online_sender_key: crate::authcode::types::DpopKeyThumbprint,
    },
}

impl Grant {
    fn parts(&self) -> (&'static str, Option<&OrganizationAuthority>, Option<&str>) {
        match self {
            Self::OidcOffline => ("oidc_offline", None, None),
            Self::OrganizationOffline { organization } => {
                ("organization_offline", Some(organization), None)
            }
            Self::OrganizationOnline {
                organization,
                online_sender_key,
            } => (
                "organization_online",
                Some(organization),
                Some(online_sender_key.as_str()),
            ),
        }
    }
}

/// Values obtained from the authoritative records for one authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub environment_id: Uuid,
    pub end_user_id: Uuid,
    pub identity_revision: i64,
    pub client_registration_id: Uuid,
    pub client_revision: i64,
    pub profile_revision: i64,
    pub policy_id: Uuid,
    pub policy_revision: i64,
    pub token_resource: String,
    pub grant: Grant,
}

/// OAuth scopes and resource privileges approved together by one user decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    pub scopes: BTreeSet<String>,
    pub privileges: BTreeSet<String>,
}

impl Ceiling {
    pub fn covers(&self, requested: &Self) -> bool {
        requested.scopes.is_subset(&self.scopes) && requested.privileges.is_subset(&self.privileges)
    }
}

impl Authority {
    pub(crate) fn valid(&self, ceiling: &Ceiling) -> bool {
        let (_, organization, sender) = self.grant.parts();
        let bounded =
            |s: &str| !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control);
        let version = |v: i64| (1..i64::MAX).contains(&v);
        [
            self.environment_id,
            self.end_user_id,
            self.client_registration_id,
            self.policy_id,
        ]
        .iter()
        .all(|id| !id.is_nil())
            && [
                self.identity_revision,
                self.client_revision,
                self.profile_revision,
                self.policy_revision,
            ]
            .into_iter()
            .all(version)
            && bounded(&self.token_resource)
            && (1..=256).contains(&ceiling.scopes.len())
            && ceiling
                .scopes
                .iter()
                .all(|s| s.len() <= 256 && crate::oauth_scope::is_scope_token(s))
            && ceiling.scopes.contains("offline_access") == sender.is_none()
            && !ceiling.privileges.contains("organization.members.manage")
            && (sender.is_some()
                || !ceiling
                    .privileges
                    .contains("organization.invitations.issue"))
            && ceiling.privileges.len() <= crate::organizations::MAX_PRIVILEGES
            && ceiling
                .privileges
                .iter()
                .all(|s| crate::organizations::valid_key(s))
            && match organization {
                None => ceiling.privileges.is_empty() && ceiling.scopes.contains("openid"),
                Some(o) => {
                    !ceiling.privileges.is_empty()
                        && bounded(&o.rar_audience)
                        && [
                            o.organization_id,
                            o.domain_id,
                            o.domain_incarnation,
                            o.client_binding_id,
                            o.membership_incarnation,
                        ]
                        .iter()
                        .all(|id| !id.is_nil())
                        && [
                            o.domain_revision,
                            o.client_binding_revision,
                            o.organization_generation,
                            o.membership_generation,
                        ]
                        .into_iter()
                        .all(version)
                        && o.role_versions.len() <= crate::organizations::MAX_ROLES
                        && o.role_versions
                            .iter()
                            .all(|(role, v)| crate::organizations::valid_key(role) && version(*v))
                }
            }
    }
}

#[cfg(test)]
pub(crate) mod tests;
