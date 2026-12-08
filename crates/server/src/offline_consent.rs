//! Operator opt-in for refresh-backed user consent at the issuer.
//! A policy applies to one resource and, for Organizations, one exact RAR audience.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

mod dependency;
pub use dependency::Dependency;
pub(crate) use dependency::Origin;
mod eligibility;
pub(crate) mod policy;
#[cfg(test)]
pub(crate) mod publication_probe;
pub(crate) mod registration;
pub(crate) use eligibility::{qualifying_request, web_callback};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantKind {
    OidcOffline,
    OrganizationOffline,
}

impl GrantKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::OidcOffline => "oidc_offline",
            Self::OrganizationOffline => "organization_offline",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Target {
    pub(crate) kind: GrantKind,
    pub(crate) resource: String,
    pub(crate) audience: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Registration {
    pub(crate) environment_id: Uuid,
    pub(crate) configuration_id: Uuid,
    pub(crate) configuration_revision: i64,
    pub(crate) selection_revision: i64,
    pub(crate) registration_id: Uuid,
    pub(crate) client_revision: i64,
    pub(crate) profile_id: Uuid,
    pub(crate) profile_revision: i64,
    pub(crate) environment_revision: i64,
}

/// Source captured from an authenticated PAR. It never comes from the browser.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    pub(crate) registration: Registration,
    pub(crate) policy_id: Uuid,
    pub(crate) policy_revision: i64,
    pub(crate) target: Target,
}

pub(crate) struct Request {
    pub(crate) target: Target,
    pub(crate) scopes: BTreeSet<String>,
    pub(crate) privileges: BTreeSet<String>,
}

/// Stable storage-to-protocol classification for a failed authority read.
pub(crate) const PUBLICATION_UNAVAILABLE: &str = "offline consent authority unavailable";
