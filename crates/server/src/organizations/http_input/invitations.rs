use super::InputError;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IssueInvitationRequest {
    pub recipient: String,
    pub roles: Vec<String>,
    pub lifetime_seconds: Option<i64>,
    pub reason: String,
}

impl IssueInvitationRequest {
    pub fn roles(&self) -> Result<BTreeSet<String>, InputError> {
        let roles: BTreeSet<_> = self.roles.iter().cloned().collect();
        if roles.len() != self.roles.len()
            || roles.is_empty()
            || roles.len() > crate::organizations::MAX_ROLES
            || !crate::organizations::model::valid_keys(&roles, crate::organizations::MAX_ROLES)
        {
            return Err(InputError::Invalid);
        }
        Ok(roles)
    }
}

/// Secrets are write-only inputs; never derive Debug or emit them in responses.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecipientChallengeRequest {
    pub invitation_capability: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcceptInvitationRequest {
    pub invitation_capability: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = "uuid"))]
    pub challenge_id: uuid::Uuid,
    pub challenge_capability: String,
}

/// The hosted client negotiates independent contact evidence explicitly. Legacy
/// clients keep the exact original challenge request and response.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum InvitationDecisionRequest {
    Challenge(AcceptInvitationRequest),
    Contact(VerifiedContactDecision),
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifiedContactDecision {
    pub invitation_capability: String,
    pub proof_mode: VerifiedContactMode,
    #[cfg_attr(feature="openapi",schema(value_type=String,format="uuid"))]
    pub decision_id: uuid::Uuid,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum VerifiedContactMode {
    #[serde(rename = "verified_contact_v1")]
    VerifiedContactV1,
}
