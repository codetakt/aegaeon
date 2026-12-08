//! Identity established by the callback independently of optional assurance claims.
use crate::organizations::authentication::OriginalAuthentication;
use crate::upstream::UpstreamConnectionContext;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::web) struct UpstreamOwner {
    pub context: UpstreamConnectionContext,
    pub issuer: String,
    pub upstream_client_id: String,
    pub upstream_subject_hash: String,
    pub user_id: Uuid,
    pub subject: String,
    pub identity_revision: i64,
    pub account_link_id: Uuid,
    pub account_link_revision: i64,
    pub account_link_provenance: String,
}

impl From<&OriginalAuthentication> for UpstreamOwner {
    fn from(facts: &OriginalAuthentication) -> Self {
        Self {
            context: facts.context,
            issuer: facts.issuer.clone(),
            upstream_client_id: facts.upstream_client_id.clone(),
            upstream_subject_hash: facts.upstream_subject_hash.clone(),
            user_id: facts.user_id,
            subject: facts.subject.clone(),
            identity_revision: facts.identity_revision,
            account_link_id: facts.account_link_id,
            account_link_revision: facts.account_link_revision,
            account_link_provenance: facts.account_link_provenance.clone(),
        }
    }
}

impl UpstreamOwner {
    pub(in crate::web) fn matches_session(
        &self,
        origin: Option<super::AuthenticationOrigin>,
        subject: &str,
    ) -> bool {
        self.subject == subject
            && self.identity_revision > 0
            && self.account_link_revision > 0
            && !self.user_id.is_nil()
            && !self.account_link_id.is_nil()
            && origin
                == Some(super::AuthenticationOrigin::Upstream {
                    connection_id: self.context.connection_id,
                })
    }
}
