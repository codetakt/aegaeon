//! Explicit Environment contact verification, independent of signup/recovery.
use crate::management::types::PolicyDocument;
use crate::organizations::AuthorityError;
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
    /// Refuses unsupported versions, bounds and stronger default
    /// authentication requirements that a local password cannot satisfy.
    pub fn validate(&self, policy: &PolicyDocument) -> Result<(), AuthorityError> {
        if self.version != 1
            || self.environment_id.is_nil()
            || !(60..=900).contains(&self.proof_ttl_seconds)
            || policy
                .default_acr
                .as_ref()
                .is_some_and(|required| Some(required) != policy.local_password_acr.as_ref())
        {
            return Err(AuthorityError::Invalid);
        }
        Ok(())
    }
}
