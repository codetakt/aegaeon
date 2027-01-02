//! Explicit Environment policy; absence disables password recovery.
use crate::management::types::PolicyDocument;
use crate::organizations::AuthorityError;
use aegaeon_pure::local_auth::continuation::{Continuation, MountedCeremonies};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Configuration {
    pub version: u8,
    pub environment_id: Uuid,
    pub proof_ttl_seconds: u32,
    /// SHA256 of a distinct private 32-byte random budget key, not the key.
    pub budget_key_sha256: String,
}

impl Configuration {
    /// # Errors
    /// Refuses unknown versions, unbounded proof lifetimes and authentication
    /// policies that no mounted password-based ceremony can complete after a
    /// reset (#581).
    pub fn validate(&self, policy: &PolicyDocument) -> Result<(), AuthorityError> {
        self.validate_with(
            policy,
            crate::local_auth_ceremonies::mounted(Continuation::PasswordReset),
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
            || self.budget_key_sha256.len() != 64
            || !self
                .budget_key_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(AuthorityError::Invalid);
        }
        crate::local_auth_ceremonies::admit(policy, mounted, Continuation::PasswordReset)
    }
}
