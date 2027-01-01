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
        self.authority(state, tx).await.map(|(owner, _)| owner)
    }

    pub(super) async fn authority(
        &self,
        state: &AppState,
        tx: &mut sqlx::PgTransaction<'_>,
    ) -> Result<(Uuid, crate::offline_consent::Origin), StatusCode> {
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
                    && local.session_satisfies_policy(
                        &state.cfg.effective_local_auth_policy(),
                        s.acr.as_deref(),
                        None,
                    )
                    && local
                        .current_under_policy_on(
                            tx,
                            &s.user_id,
                            Some(&state.cfg.effective_local_auth_policy()),
                            Some(
                                i64::try_from(s.auth_time_epoch_secs)
                                    .map_err(|_| StatusCode::UNAUTHORIZED)?,
                            ),
                            true,
                        )
                        .await
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)? =>
            {
                Ok((
                    local.end_user_id(),
                    crate::offline_consent::Origin::Local(Box::new(local.clone())),
                ))
            }
            (Some(AuthenticationOrigin::Upstream { .. }), None, original) => {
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
                let owner = facts
                    .current_owner(tx, &state.issuer, session_time)
                    .await
                    .map_err(|_| DOWN)?;
                owner
                    .map(|id| {
                        (
                            id,
                            crate::offline_consent::Origin::Upstream(Box::new(facts.clone())),
                        )
                    })
                    .ok_or(StatusCode::UNAUTHORIZED)
            }
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    }
}
