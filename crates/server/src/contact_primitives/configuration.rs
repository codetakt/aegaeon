//! Explicit Environment contact verification, independent of signup/recovery.
use crate::management::types::PolicyDocument;
use crate::organizations::AuthorityError;
use aegaeon_pure::local_auth::continuation::{Continuation, MountedCeremonies};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Absence from the active configuration disables contact verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Configuration {
    pub version: u8,
    pub environment_id: Uuid,
    pub authentication: Authentication,
    pub proof_ttl_seconds: u32,
}

/// Only an actual local-password recheck is currently implemented. Unknown or
/// stronger methods cannot silently fall back to this method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    LocalPassword,
}

impl Configuration {
    /// # Errors
    /// Refuses unsupported versions, bounds and default authentication
    /// requirements that no mounted fresh re-authentication ceremony can
    /// satisfy (#581).
    pub fn validate(&self, policy: &PolicyDocument) -> Result<(), AuthorityError> {
        self.validate_with(
            policy,
            crate::local_auth_ceremonies::mounted(Continuation::ContactVerification),
        )
    }

    pub(crate) fn validate_with(
        &self,
        policy: &PolicyDocument,
        mounted: MountedCeremonies,
    ) -> Result<(), AuthorityError> {
        if self.version != 1
            || self.environment_id.is_nil()
            || !(60..=900).contains(&self.proof_ttl_seconds)
        {
            return Err(AuthorityError::Invalid);
        }
        crate::local_auth_ceremonies::admit(policy, mounted, Continuation::ContactVerification)
    }
}
