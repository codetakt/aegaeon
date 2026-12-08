//! Identity established by the callback independently of optional assurance claims.
use super::OriginalAuthentication;
use crate::upstream::UpstreamConnectionContext;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpstreamOwner {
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
    pub(crate) async fn current_owner(
        &self,
        tx: &mut sqlx::PgTransaction<'_>,
        issuer: &str,
        session_time: i64,
    ) -> sqlx::Result<Option<Uuid>> {
        sqlx::query_scalar("SELECT u.id FROM aegaeon.end_users u JOIN aegaeon.account_links l
                    ON l.end_user_id=u.id AND l.environment_id=u.environment_id JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
                    JOIN aegaeon.connections c ON c.id=l.connection_id AND c.environment_id=e.environment_id
                    WHERE u.id=$1 AND u.environment_id=$2 AND u.subject=$3 COLLATE \"C\" AND u.status='ACTIVE'
                    AND u.organization_identity_revision=$4 AND u.organization_reauthentication_after<$5
                    AND l.id=$6 AND l.binding_revision=$7 AND l.binding_provenance=$8 AND l.connection_id=$9
                    AND l.upstream_issuer=$10 COLLATE \"C\" AND l.upstream_sub_hash=$11 COLLATE \"C\"
                    AND e.configuration_version_id=$12 AND c.configuration_version_id=e.configuration_version_id AND c.status='ACTIVE'
                    AND c.deleted_at IS NULL AND c.connection_type='OIDC' AND c.issuer_url=$10 COLLATE \"C\"
                    AND c.client_id=$13 COLLATE \"C\" AND e.team_id=$14 AND e.tenant_id=$15
                    AND e.issuer_url=$16 COLLATE \"C\" FOR SHARE OF e,u,l,c")
                    .bind(self.user_id).bind(self.context.environment_id).bind(&self.subject).bind(self.identity_revision).bind(session_time)
                    .bind(self.account_link_id).bind(self.account_link_revision).bind(&self.account_link_provenance).bind(self.context.connection_id)
                    .bind(&self.issuer).bind(&self.upstream_subject_hash).bind(self.context.configuration_version_id).bind(&self.upstream_client_id)
                    .bind(self.context.team_id).bind(self.context.tenant_id).bind(issuer)
                    .fetch_optional(&mut **tx).await
    }
}
