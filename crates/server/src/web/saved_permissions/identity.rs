use super::*;
use crate::web::auth_session::AuthenticationOrigin;

pub(super) struct Browser {
    pub sid: String,
}

pub(super) fn browser(headers: &HeaderMap) -> Result<Browser, StatusCode> {
    let sid =
        super::super::form_helpers::unique_cookie(headers, super::super::AUTH_SESSION_COOKIE_NAME)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
    if !Uuid::parse_str(&sid).is_ok_and(|v| !v.is_nil() && v.to_string() == sid) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Browser { sid })
}

impl Browser {
    pub(super) async fn owner(
        &self,
        state: &AppState,
        tx: &mut sqlx::PgTransaction<'_>,
    ) -> Result<Uuid, StatusCode> {
        let s = state
            .browser_auth
            .auth_sessions
            .lock_browser_session(tx, &self.sid)
            .await
            .map_err(|_| DOWN)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        match (
            &s.origin,
            &s.local_authentication,
            &s.original_authentication,
        ) {
            (Some(AuthenticationOrigin::Local), Some(local), None)
                if local.environment_id() == state.environment_id
                    && local.issuer() == state.issuer.as_str()
                    && local
                        .current_on(tx, &s.user_id, true)
                        .await
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)? =>
            {
                Ok(local.end_user_id())
            }
            (Some(AuthenticationOrigin::Upstream { connection_id }), None, original) => {
                let legacy_owner;
                let (facts, session_time) = match (original, &s.upstream_owner) {
                    (Some(evidence), None)
                        if i64::try_from(s.auth_time_epoch_secs)
                            .ok()
                            .zip(i64::try_from(s.created_at_epoch_secs).ok())
                            .is_some_and(|(auth, created)| {
                                evidence.matches_session(&s.user_id, auth, created)
                            }) =>
                    {
                        legacy_owner = crate::web::auth_session::UpstreamOwner::from(evidence);
                        (&legacy_owner, evidence.auth_time)
                    }
                    // A verified identity link permits management of one's approvals. It
                    // does not supply signed upstream authentication time for step-up.
                    (None, Some(owner)) => (
                        owner,
                        i64::try_from(s.created_at_epoch_secs)
                            .map_err(|_| StatusCode::UNAUTHORIZED)?,
                    ),
                    _ => return Err(StatusCode::UNAUTHORIZED),
                };
                if facts.context.environment_id != state.environment_id
                    || !facts.matches_session(s.origin, &s.user_id)
                {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let owner=sqlx::query_scalar("SELECT u.id FROM aegaeon.end_users u JOIN aegaeon.account_links l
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
                    .bind(facts.user_id).bind(state.environment_id).bind(&s.user_id).bind(facts.identity_revision).bind(session_time)
                    .bind(facts.account_link_id).bind(facts.account_link_revision).bind(&facts.account_link_provenance).bind(*connection_id)
                    .bind(&facts.issuer).bind(&facts.upstream_subject_hash).bind(facts.context.configuration_version_id).bind(&facts.upstream_client_id)
                    .bind(facts.context.team_id).bind(facts.context.tenant_id).bind(state.issuer.as_str())
                    .fetch_optional(&mut **tx).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
                owner.ok_or(StatusCode::UNAUTHORIZED)
            }
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    }
}
