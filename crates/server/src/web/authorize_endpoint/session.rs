use axum::{
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::authcode::types::AuthorizationRequest as AuthzReq;
use crate::upstream::UpstreamClaimReleasePolicy;

use super::super::auth_session::{AuthSession, AuthenticationOrigin};
use super::super::auth_session_flow::{
    auth_session_acr_satisfies_required, session_authority_acr_satisfies_required,
};
use super::super::authorize_context::AuthorizeRequestContext;
use super::super::form_helpers::auth_session_cookie;
use super::super::oauth_errors::{
    json_error_with_iss, no_cache_header_error, no_cache_json_error_with_iss,
};
use super::super::{
    auth_session_store_lookup_error_response, authorize_error_response, clock_error_response,
    now_epoch_secs, parse_acr_values, select_supported_acr, AppState, AuthorizeErrorContext,
};

pub(super) struct AuthorizeDecision {
    pub(super) now: u64,
    pub(super) cookie_session_id: Option<String>,
    pub(super) current_session: Option<AuthSession>,
    pub(super) selected_acr: Option<String>,
    pub(super) session_acr: Option<String>,
    pub(super) stepup_required: bool,
    pub(super) needs_login: bool,
}

#[derive(Clone)]
pub(super) struct AuthorizeSessionState {
    pub(super) local_authentication: Option<crate::local_credentials::LocalCredentialAuthority>,
    pub(super) session_origin: Option<AuthenticationOrigin>,
    pub(super) session_id: Option<String>,
    pub(super) set_cookie: Option<String>,
    pub(super) auth_time_epoch_secs: i64,
    pub(super) user_id: String,
    pub(super) session_acr: Option<String>,
    pub(super) session_amr: Option<Vec<String>>,
    pub(super) claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub(super) local_login_allowed: bool,
    pub(super) original_authentication:
        Option<crate::organizations::authentication::OriginalAuthentication>,
}

pub(in crate::web) fn authorize_requested_max_age(req: &AuthzReq) -> Option<u64> {
    req.request_object_claims
        .as_ref()
        .and_then(|claims| claims.max_age)
        .or(req.max_age)
}

fn authorize_error_context<'a>(
    state: &'a AppState,
    ctx: &'a AuthorizeRequestContext,
    issuer_base: &'a str,
) -> AuthorizeErrorContext<'a> {
    super::issue::authorize_error_context(
        state,
        &ctx.req,
        ctx.response_mode,
        issuer_base,
        ctx.state_for_echo.as_deref(),
        ctx.presentation(state).locale,
    )
}

pub(in crate::web) fn authorize_selected_acr(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    issuer_base: &str,
) -> Result<Option<String>, Response> {
    let acr_values = ctx
        .req
        .request_object_claims
        .as_ref()
        .and_then(|claims| claims.acr_values.as_deref())
        .or(ctx.req.acr_values.as_deref());
    let requested = parse_acr_values(acr_values);
    if requested.is_empty() {
        return Ok(None);
    }
    select_supported_acr(&requested, state.cfg.acr_values_supported.as_slice())
        .ok_or_else(|| {
            authorize_error_response(
                authorize_error_context(state, ctx, issuer_base),
                "invalid_request",
                Some("acr_values contains unsupported values"),
            )
        })
        .map(Some)
}

fn stepup_store_operation_error_response(
    issuer_base: &str,
    operation: &str,
    _error: &str,
) -> Response {
    tracing::error!(operation, "step-up challenge store operation failed");
    no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("step-up challenge store unavailable"),
        issuer_base,
    )
}

pub(super) async fn authorize_decide_session(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &AuthorizeRequestContext,
    issuer_base: &str,
) -> Result<AuthorizeDecision, Response> {
    let now = now_epoch_secs().map_err(|_| clock_error_response(issuer_base))?;
    let prompt_has_none = ctx.prompt.contains("none");
    let prompt_has_login = ctx.prompt.contains("login");
    let cookie_session_id = auth_session_cookie(headers)
        .map_err(|err| no_cache_header_error(issuer_base, "Cookie", err))?
        .filter(|sid| !sid.is_empty());
    let mut current_session = match cookie_session_id.as_deref() {
        Some(sid) => state
            .browser_auth
            .auth_sessions
            .try_get_async(sid.to_string())
            .await
            .map_err(|err| auth_session_store_lookup_error_response(issuer_base, &err))?,
        None => None,
    };
    let local_auth_policy = state.cfg.effective_local_auth_policy();
    recheck_live_local_session(state, &local_auth_policy, &mut current_session, issuer_base)
        .await?;
    super::super::authorize_reauthentication::verify_session(
        ctx,
        cookie_session_id.as_deref(),
        current_session.as_ref(),
    )?;
    let selected_acr = authorize_selected_acr(state, ctx, issuer_base)?;
    let max_age = authorize_requested_max_age(&ctx.req);
    let session_acr = current_session
        .as_ref()
        .and_then(|session| session.acr.clone());
    let acr_mismatch = !auth_session_acr_satisfies_required(
        &local_auth_policy,
        current_session.as_ref(),
        selected_acr.as_deref(),
    );
    let max_age_exceeded = match (max_age, current_session.as_ref()) {
        (Some(max_age_secs), Some(session)) => {
            if max_age_secs == 0 {
                !ctx.reauthenticated
            } else {
                now.saturating_sub(session.auth_time_epoch_secs) > max_age_secs
            }
        }
        (Some(_), None) => true,
        _ => false,
    };
    let stepup_required = acr_mismatch || max_age_exceeded;
    if stepup_required {
        let reason = match (acr_mismatch, max_age_exceeded) {
            (true, true) => "required_acr_and_max_age",
            (true, false) => "required_acr_mismatch",
            (false, true) => "required_max_age",
            (false, false) => "required_unknown",
        };
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event(reason);
        });
        tracing::info!(
            client_id = %ctx.client_id_for_error,
            event = "stepup_required",
            reason = reason,
            "step-up authentication required"
        );
    }
    let needs_login =
        current_session.is_none() || (prompt_has_login && !ctx.reauthenticated) || stepup_required;
    if prompt_has_none && needs_login {
        let description = if stepup_required {
            "prompt=none but step-up authentication is required"
        } else {
            "prompt=none but user is not logged in"
        };
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("prompt_none_login_required");
        });
        tracing::info!(
            client_id = %ctx.client_id_for_error,
            event = "stepup_prompt_none_rejected",
            stepup_required = stepup_required,
            "prompt=none rejected"
        );
        return Err(authorize_error_response(
            authorize_error_context(state, ctx, issuer_base),
            "login_required",
            Some(description),
        ));
    }
    Ok(AuthorizeDecision {
        now,
        cookie_session_id,
        current_session,
        selected_acr,
        session_acr,
        stepup_required,
        needs_login,
    })
}

pub(in crate::web) async fn recheck_live_local_session(
    state: &AppState,
    local_auth_policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    current_session: &mut Option<AuthSession>,
    issuer_base: &str,
) -> Result<(), Response> {
    let Some(session) = current_session.as_ref() else {
        return Ok(());
    };
    let Some(local) = session.local_authentication.as_ref() else {
        return Ok(());
    };
    let Ok(authenticated_at) = i64::try_from(session.auth_time_epoch_secs) else {
        *current_session = None;
        return Ok(());
    };
    if !local.session_satisfies_policy(local_auth_policy, session.acr.as_deref(), None) {
        *current_session = None;
        return Ok(());
    }
    let mut conn =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|err| {
                auth_session_store_lookup_error_response(issuer_base, &err.to_string())
            })?;
    let roles = &state.cfg.local_auth_role_backup;
    let live_res = match conn.as_mut() {
        Ok(c) => match local
            .current_under_policy_on(
                c,
                &session.user_id,
                Some(local_auth_policy),
                Some(authenticated_at),
                false,
            )
            .await
        {
            // #581-H1: a live session is also rechecked against the roles
            // the subject holds now, so a role granted after sign-in (or
            // during a step-up whose completion issued a fresh session)
            // cannot be satisfied by a backup-eligible or unknown-BE
            // credential on any authorization path.
            // A storage failure of this read is `503 temporarily_unavailable`
            // and never a usable or a dropped session; only a successful
            // read that refuses the role drops the session (re-authentication).
            Ok(true) if !roles.is_empty() => crate::local_auth_role_assurance::held_roles_permit(
                c,
                local_auth_policy,
                roles,
                local,
            )
            .await
            .map(|holds| {
                if holds {
                    LiveLocalSession::Current
                } else {
                    LiveLocalSession::RoleAssuranceUnsatisfied
                }
            })
            .map_err(|_| LiveRecheckError::RoleAssurance),
            Ok(true) => Ok(LiveLocalSession::Current),
            Ok(false) => Ok(LiveLocalSession::Stale),
            Err(err) => Err(LiveRecheckError::Session(err)),
        },
        Err(err) => Err(LiveRecheckError::Session(err)),
    };
    conn.release().await;
    let live = live_res.map_err(|err| match err {
        LiveRecheckError::Session(err) => {
            auth_session_store_lookup_error_response(issuer_base, &err.to_string())
        }
        LiveRecheckError::RoleAssurance => role_assurance_recheck_error_response(issuer_base),
    })?;
    match live {
        LiveLocalSession::Current => {}
        LiveLocalSession::Stale => *current_session = None,
        LiveLocalSession::RoleAssuranceUnsatisfied => {
            crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
                metrics.record_stepup_event("role_assurance_unsatisfied");
            });
            tracing::info!(
                event = "session_role_assurance_unsatisfied",
                "local session does not satisfy the subject's current role assurance"
            );
            *current_session = None;
        }
    }
    Ok(())
}

/// Outcome of the live recheck of a local browser session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveLocalSession {
    Current,
    Stale,
    RoleAssuranceUnsatisfied,
}

/// Which read of the live recheck failed.
enum LiveRecheckError {
    Session(sqlx::Error),
    RoleAssurance,
}

/// The role-assurance read could not be completed: the session is neither
/// used nor treated as refused (#581-H1).
fn role_assurance_recheck_error_response(issuer_base: &str) -> Response {
    tracing::error!(
        operation = "session_role_recheck",
        "local session role assurance recheck failed"
    );
    crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
        metrics.record_stepup_event("role_assurance_unavailable");
    });
    no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("role assurance recheck unavailable"),
        issuer_base,
    )
}

pub(super) async fn resolve_authorize_session_state(
    decision: &AuthorizeDecision,
    issuer_base: &str,
) -> Result<AuthorizeSessionState, Response> {
    let Some(session) = decision.current_session.as_ref() else {
        return Err(json_error_with_iss(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            Some("session state inconsistent"),
            issuer_base,
        ));
    };
    Ok(AuthorizeSessionState {
        session_origin: session.origin,
        session_id: decision.cookie_session_id.clone(),
        set_cookie: None,
        auth_time_epoch_secs: session.auth_time_epoch_secs.cast_signed(),
        user_id: session.user_id.clone(),
        session_acr: decision.session_acr.clone(),
        session_amr: session
            .amr
            .clone()
            .or_else(|| {
                session
                    .local_authentication
                    .as_ref()
                    .map(crate::local_credentials::LocalCredentialAuthority::amr_strings)
            })
            .or_else(|| {
                session
                    .original_authentication
                    .as_ref()
                    .and_then(|orig| orig.amr.clone())
            }),
        claim_release_policy: session.claim_release_policy.clone(),
        local_authentication: session.local_authentication.clone(),
        local_login_allowed: session.origin
            == Some(crate::web::auth_session::AuthenticationOrigin::Local)
            && session.original_authentication.is_none()
            && session.upstream_logout.is_none()
            && session.claim_release_policy.is_none(),
        original_authentication: session.original_authentication.clone().filter(|facts| {
            match session.origin {
                Some(crate::web::auth_session::AuthenticationOrigin::Upstream {
                    connection_id,
                }) => facts.context.connection_id == connection_id,
                None => true, // A legacy row can still carry authenticated, provider-specific evidence.
                Some(crate::web::auth_session::AuthenticationOrigin::Local) => false,
            }
        }),
    })
}

fn session_satisfies_stepup_requirements(
    local_auth_policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    req: &AuthzReq,
    reauthenticated: bool,
    decision: &AuthorizeDecision,
    session: &AuthorizeSessionState,
) -> bool {
    let acr_satisfied = session_authority_acr_satisfies_required(
        local_auth_policy,
        session.session_origin,
        session.original_authentication.is_some(),
        session.local_authentication.as_ref(),
        session.session_acr.as_deref(),
        decision.selected_acr.as_deref(),
    );
    let max_age_satisfied = authorize_requested_max_age(req).is_none_or(|max_age| {
        if max_age == 0 {
            reauthenticated
        } else {
            u64::try_from(session.auth_time_epoch_secs)
                .ok()
                .is_some_and(|auth_time| decision.now.saturating_sub(auth_time) <= max_age)
        }
    });
    acr_satisfied && max_age_satisfied
}

fn authorize_session_satisfies_stepup(
    local_auth_policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    ctx: &AuthorizeRequestContext,
    decision: &AuthorizeDecision,
    session: &AuthorizeSessionState,
) -> bool {
    session_satisfies_stepup_requirements(
        local_auth_policy,
        &ctx.req,
        ctx.reauthenticated,
        decision,
        session,
    )
}

pub(in crate::web) fn stepup_request_id(
    req: &AuthzReq,
    acr: Option<&str>,
    max_age: Option<u64>,
) -> String {
    fn hash_component(hasher: &mut aegaeon_crypto::hash::Sha256Hasher, label: &str, value: &str) {
        hasher.update(label.as_bytes());
        hasher.update(&[0]);
        hasher.update(value.as_bytes());
        hasher.update(&[0]);
    }

    let mut hasher = aegaeon_crypto::hash::Sha256Hasher::new();
    hasher.update(b"aegaeon:authorization-stepup:v3");
    if let Some(key) = req.dpop_jkt.as_ref() {
        hash_component(&mut hasher, "dpop_jkt", key.as_str());
    }
    hash_component(&mut hasher, "client_id", &req.client_id);
    hash_component(&mut hasher, "response_type", &req.response_type);

    if let Some(value) = req.redirect_uri.as_deref() {
        hash_component(&mut hasher, "redirect_uri", value);
    }
    if let Some(value) = req.scope.as_deref() {
        hash_component(&mut hasher, "scope", value);
    }
    if let Some(value) = req.state.as_deref() {
        hash_component(&mut hasher, "state", value);
    }
    if let Some(value) = req.nonce.as_deref() {
        hash_component(&mut hasher, "nonce", value);
    }
    if let Some(value) = req.resource.as_deref() {
        hash_component(&mut hasher, "resource", value);
    }
    if let Some(value) = req.request_uri.as_deref() {
        hash_component(&mut hasher, "request_uri", value);
    }
    if let Some(value) = req.request_object.as_deref() {
        hash_component(&mut hasher, "request_object", value);
    }
    if let Some(value) = req.authorization_details.as_ref() {
        if let Ok(serialized) = serde_json::to_string(value) {
            hash_component(&mut hasher, "authorization_details", &serialized);
        }
    }
    if let Some(value) = acr {
        hash_component(&mut hasher, "acr", value);
    }
    if let Some(value) = max_age {
        hash_component(&mut hasher, "max_age", &value.to_string());
    }

    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Debug)]
enum StepUpGateStoreOutcome {
    Consumed,
    Issued(Option<crate::stepup::StepUpChallenge>),
}

async fn try_advance_stepup_challenge(
    store: &crate::stepup::StepUpStore,
    client_id: &str,
    session_id: &str,
    request_id: &str,
    now: u64,
) -> Result<StepUpGateStoreOutcome, String> {
    if store
        .try_consume_completed_async(client_id, session_id, request_id, now)
        .await?
    {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("challenge_consumed");
        });
        return Ok(StepUpGateStoreOutcome::Consumed);
    }
    let challenge = store
        .try_issue_challenge_async(client_id, session_id, request_id, now)
        .await?;
    if challenge.is_some() {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("challenge_issued");
        });
    }
    Ok(StepUpGateStoreOutcome::Issued(challenge))
}

/// Recheck `roleDisallowBackupEligible` against the subject's roles as
/// currently resolved on the server (#581 F-3). A role granted after a
/// challenge was issued, or a synced or unknown-BE WebAuthn credential, keeps
/// the step-up unsatisfied. Without a configured role list nothing is read.
async fn stepup_role_assurance_holds(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    local_auth_policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    session: &AuthorizeSessionState,
    issuer_base: &str,
) -> Result<bool, Response> {
    let roles = &state.cfg.local_auth_role_backup;
    let Some(local) = session.local_authentication.as_ref() else {
        return Ok(true);
    };
    if roles.is_empty() {
        return Ok(true);
    }
    let mut conn =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|err| {
                stepup_store_operation_error_response(issuer_base, "role_recheck", &err.to_string())
            })?;
    let result = match conn.as_mut() {
        Ok(c) => {
            crate::local_auth_role_assurance::held_roles_permit(c, local_auth_policy, roles, local)
                .await
        }
        Err(err) => Err(err),
    };
    conn.release().await;
    let holds = result.map_err(|err| {
        stepup_store_operation_error_response(issuer_base, "role_recheck", &err.to_string())
    })?;
    if !holds {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("role_assurance_unsatisfied");
        });
        tracing::info!(
            client_id = %ctx.client_id_for_error,
            event = "stepup_role_assurance_unsatisfied",
            "step-up session does not satisfy the subject's current role assurance"
        );
    }
    Ok(holds)
}

pub(super) async fn authorize_stepup_gate(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    decision: &AuthorizeDecision,
    session: &AuthorizeSessionState,
    issuer_base: &str,
) -> Result<bool, Response> {
    if !decision.stepup_required {
        return Ok(true);
    }
    // A completed legacy challenge cannot override the current session's ACR
    // or freshness. It may have been completed before the positive age limit.
    let local_auth_policy = state.cfg.effective_local_auth_policy();
    if !authorize_session_satisfies_stepup(&local_auth_policy, ctx, decision, session) {
        return Ok(false);
    }
    if !stepup_role_assurance_holds(state, ctx, &local_auth_policy, session, issuer_base).await? {
        return Ok(false);
    }
    if decision.needs_login {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("fresh_login_satisfied");
        });
        tracing::info!(
            client_id = %ctx.client_id_for_error,
            event = "stepup_fresh_login_satisfied",
            "step-up requirement satisfied by a fresh local authentication"
        );
        return Ok(true);
    }
    let Some(session_id) = session.session_id.as_deref() else {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics.record_stepup_event("challenge_missing_session");
        });
        return Err(authorize_error_response(
            authorize_error_context(state, ctx, issuer_base),
            "server_error",
            Some("step-up session is missing"),
        ));
    };
    let request_id = stepup_request_id(
        &ctx.req,
        decision.selected_acr.as_deref(),
        authorize_requested_max_age(&ctx.req),
    );
    let result = try_advance_stepup_challenge(
        state.protocol.stepup_store.as_ref(),
        &ctx.req.client_id,
        session_id,
        &request_id,
        decision.now,
    )
    .await;
    match result {
        Ok(StepUpGateStoreOutcome::Consumed) => {
            tracing::info!(
                client_id = %ctx.client_id_for_error,
                session_hash = %crate::util::secret_log_fingerprint(session_id),
                event = "stepup_challenge_consumed",
                request_id = %request_id,
                "completed step-up challenge consumed"
            );
            Ok(true)
        }
        Ok(StepUpGateStoreOutcome::Issued(challenge)) => {
            if let Some(challenge) = challenge {
                tracing::warn!(
                    client_id = %ctx.client_id_for_error,
                    session_hash = %crate::util::secret_log_fingerprint(session_id),
                    challenge_id = %challenge.id,
                    event = "stepup_challenge_issued",
                    request_id = %request_id,
                    "step-up challenge issued; fresh authentication required"
                );
            } else {
                tracing::warn!(
                    client_id = %ctx.client_id_for_error,
                    session_hash = %crate::util::secret_log_fingerprint(session_id),
                    event = "stepup_challenge_issue_overflow",
                    request_id = %request_id,
                    "step-up challenge could not be issued because its expiry overflowed"
                );
            }
            Ok(false)
        }
        Err(err) => Err(stepup_store_operation_error_response(
            issuer_base,
            "advance",
            &err,
        )),
    }
}

pub(super) async fn complete_authorize_stepup(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    decision: &AuthorizeDecision,
    session: &AuthorizeSessionState,
    issuer_base: &str,
) -> Result<(), Response> {
    if authorize_stepup_gate(state, ctx, decision, session, issuer_base).await? {
        return Ok(());
    }
    Err(authorize_error_response(
        authorize_error_context(state, ctx, issuer_base),
        "login_required",
        Some("step-up authentication is required"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};

    fn request(max_age: Option<u64>, acr_values: Option<&str>) -> AuthzReq {
        AuthzReq {
            dpop_jkt: None,
            response_type: "code".to_string(),
            client_id: "stepup-client".to_string(),
            iss: None,
            redirect_uri: Some("https://client.example/callback".to_string()),
            resource: None,
            authorization_details: None,
            scope: Some("openid".to_string()),
            state: Some("state".to_string()),
            nonce: Some("nonce".to_string()),
            code_challenge: None,
            code_challenge_method: None,
            request_uri: None,
            request_object: None,
            request_object_claims: None,
            acr_values: acr_values.map(ToString::to_string),
            max_age,
        }
    }

    fn install_test_metrics() {
        if crate::metrics_integration::MetricsIntegration::with_global(|_| ()).is_some() {
            return;
        }
        let registry = prometheus::Registry::new();
        let metrics = aegaeon_observability::metrics::OAuthMetrics::new(&registry)
            .expect("test metrics should initialize");
        let integration = Arc::new(crate::metrics_integration::MetricsIntegration::new(
            Arc::new(metrics),
        ));
        crate::metrics_integration::MetricsIntegration::register_global(&integration);
    }

    fn stepup_metric(event: &str) -> f64 {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics
                .metrics
                .stepup_events
                .with_label_values(&[event])
                .get()
        })
        .unwrap_or(0.0)
    }

    #[test]
    fn stepup_request_id_uses_requested_acr_without_session_fallback() {
        let req = request(Some(0), Some("urn:mfa"));
        let requested = stepup_request_id(&req, Some("urn:mfa"), Some(0));
        let session_fallback = stepup_request_id(&req, Some("urn:pwd"), Some(0));
        assert_ne!(requested, session_fallback);
        assert_eq!(requested, stepup_request_id(&req, Some("urn:mfa"), Some(0)));
    }

    #[tokio::test]
    async fn authorize_stepup_challenge_is_bound_consumed_and_replay_safe() {
        install_test_metrics();
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        let issued_before = stepup_metric("challenge_issued");
        let consumed_before = stepup_metric("challenge_consumed");

        let outcome =
            try_advance_stepup_challenge(&store, "stepup-client", "old-session", "request-id", 100)
                .await
                .expect("challenge issue should succeed");
        let StepUpGateStoreOutcome::Issued(Some(challenge)) = outcome else {
            panic!("missing challenge should remain fail-closed");
        };
        assert_eq!(challenge.client_id, "stepup-client");
        assert_eq!(challenge.session_id, "old-session");
        assert_eq!(challenge.request_id, "request-id");

        assert!(store
            .try_complete_for_request("stepup-client", "old-session", "request-id", 101,)
            .expect("challenge completion should succeed")
            .is_some());
        assert!(matches!(
            try_advance_stepup_challenge(
                &store,
                "stepup-client",
                "old-session",
                "request-id",
                101,
            )
            .await.expect("challenge consumption should succeed"),
            StepUpGateStoreOutcome::Consumed
        ));
        assert!(!store
            .try_consume_completed("stepup-client", "old-session", "request-id", 101,)
            .expect("replay check should succeed"));
        assert!(stepup_metric("challenge_issued") >= issued_before + 1.0);
        assert!(stepup_metric("challenge_consumed") >= consumed_before + 1.0);
    }

    #[tokio::test]
    async fn authorize_stepup_issue_overflow_remains_unsatisfied() {
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        assert!(matches!(
            try_advance_stepup_challenge(
                &store,
                "stepup-client",
                "old-session",
                "request-id",
                u64::MAX,
            )
            .await
            .expect("overflow is a fail-closed outcome"),
            StepUpGateStoreOutcome::Issued(None)
        ));
    }

    #[test]
    fn ordered_acr_stepup_satisfaction_preserves_achieved_acr_and_discovery_contract() {
        use aegaeon_pure::local_auth::policy::{LocalAuthPolicy, PasskeyPolicy, ProfileConfig};

        let discovery = crate::oidc::OidcDiscovery::new_with_runtime_config(
            "https://issuer.example",
            "https://issuer.example",
            &crate::metadata::MetadataRuntimeConfig::default(),
        );
        assert_eq!(discovery.claims_parameter_supported, Some(false));

        let cfg = crate::config::ServerConfig {
            local_password_acr: Some("urn:pwd".to_string()),
            ..crate::config::ServerConfig::default()
        };
        let legacy = cfg.effective_local_auth_policy();
        assert!(!legacy.has_extended_profiles_enabled());
        assert_eq!(legacy.password_only.acr.as_deref(), Some("urn:pwd"));

        let base_policy = LocalAuthPolicy {
            password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
            password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
            password_plus_security_key: ProfileConfig::enabled_with_acr("urn:sec-key"),
            passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
            attested_hardware_key: ProfileConfig::enabled_with_acr("urn:hw"),
            passkey: PasskeyPolicy {
                multifactor_eligible: false,
                disallow_backup_eligible: false,
            },
            ..LocalAuthPolicy::default()
        };

        let req = request(None, Some("urn:pwd"));
        let decision = AuthorizeDecision {
            now: 100,
            cookie_session_id: Some("sid-1".to_string()),
            current_session: None,
            selected_acr: Some("urn:pwd".to_string()),
            session_acr: Some("urn:hw".to_string()),
            stepup_required: true,
            needs_login: false,
        };
        let env_id = uuid::Uuid::new_v4();
        let user_uuid = uuid::Uuid::new_v4();
        let hw_factor = crate::local_credentials::VerifiedLocalFactor {
            kind: crate::local_credentials::LocalFactorKind::WebAuthn,
            factor_id: uuid::Uuid::new_v4(),
            security_revision: 1,
        };
        let pwd_factor = crate::local_credentials::VerifiedLocalFactor {
            kind: crate::local_credentials::LocalFactorKind::Password,
            factor_id: uuid::Uuid::new_v4(),
            security_revision: 1,
        };
        let hw_auth = crate::local_credentials::LocalCredentialAuthority::new_v2(
            "https://issuer.example".to_owned(),
            env_id,
            user_uuid,
            "user-1".to_owned(),
            1,
            aegaeon_pure::local_auth::policy::LocalAuthProfile::AttestedHardwareKey,
            vec![
                aegaeon_pure::local_auth::policy::AmrValue::Hwk,
                aegaeon_pure::local_auth::policy::AmrValue::User,
                aegaeon_pure::local_auth::policy::AmrValue::Mfa,
            ],
            vec![hw_factor],
        )
        .unwrap();
        let passkey_non_mfa_auth = crate::local_credentials::LocalCredentialAuthority::new_v2(
            "https://issuer.example".to_owned(),
            env_id,
            user_uuid,
            "user-1".to_owned(),
            1,
            aegaeon_pure::local_auth::policy::LocalAuthProfile::PasskeyUv,
            vec![aegaeon_pure::local_auth::policy::AmrValue::User],
            vec![hw_factor],
        )
        .unwrap();
        let passkey_mfa_auth = crate::local_credentials::LocalCredentialAuthority::new_v2(
            "https://issuer.example".to_owned(),
            env_id,
            user_uuid,
            "user-1".to_owned(),
            1,
            aegaeon_pure::local_auth::policy::LocalAuthProfile::PasskeyUv,
            vec![
                aegaeon_pure::local_auth::policy::AmrValue::User,
                aegaeon_pure::local_auth::policy::AmrValue::Mfa,
            ],
            vec![hw_factor],
        )
        .unwrap();
        let pwd_auth = crate::local_credentials::LocalCredentialAuthority::new_v2(
            "https://issuer.example".to_owned(),
            env_id,
            user_uuid,
            "user-1".to_owned(),
            1,
            aegaeon_pure::local_auth::policy::LocalAuthProfile::PasswordOnly,
            vec![aegaeon_pure::local_auth::policy::AmrValue::Pwd],
            vec![pwd_factor],
        )
        .unwrap();

        let local_hw_session = AuthorizeSessionState {
            local_authentication: Some(hw_auth),
            session_origin: Some(AuthenticationOrigin::Local),
            session_id: Some("sid-1".to_string()),
            set_cookie: None,
            auth_time_epoch_secs: 90,
            user_id: "user-1".to_string(),
            session_acr: Some("urn:hw".to_string()),
            session_amr: Some(vec![
                "hwk".to_string(),
                "user".to_string(),
                "mfa".to_string(),
            ]),
            claim_release_policy: None,
            local_login_allowed: true,
            original_authentication: None,
        };
        assert!(session_satisfies_stepup_requirements(
            &base_policy,
            &req,
            false,
            &decision,
            &local_hw_session,
        ));
        assert_eq!(local_hw_session.session_acr.as_deref(), Some("urn:hw"));
        // Unbound local sessions fail closed under any non-legacy policy (#580 L-a).
        let unbound_local_hw_session = AuthorizeSessionState {
            local_authentication: None,
            ..local_hw_session.clone()
        };
        assert!(!session_satisfies_stepup_requirements(
            &base_policy,
            &req,
            false,
            &decision,
            &unbound_local_hw_session,
        ));

        // Upstream session carrying the same ACR string does NOT inherit local dominance.
        let upstream_session = AuthorizeSessionState {
            local_authentication: None,
            session_origin: Some(AuthenticationOrigin::Upstream {
                connection_id: uuid::Uuid::nil(),
            }),
            local_login_allowed: false,
            ..local_hw_session
        };
        assert!(!session_satisfies_stepup_requirements(
            &base_policy,
            &req,
            false,
            &decision,
            &upstream_session,
        ));

        // Non-MFA passkey cannot satisfy TOTP; MFA-eligible passkey can.
        let totp_req = request(None, Some("urn:totp"));
        let totp_decision = AuthorizeDecision {
            selected_acr: Some("urn:totp".to_string()),
            session_acr: Some("urn:passkey".to_string()),
            ..decision
        };
        let local_passkey_non_mfa_session = AuthorizeSessionState {
            local_authentication: Some(passkey_non_mfa_auth),
            session_origin: Some(AuthenticationOrigin::Local),
            session_id: Some("sid-2".to_string()),
            set_cookie: None,
            auth_time_epoch_secs: 90,
            user_id: "user-1".to_string(),
            session_acr: Some("urn:passkey".to_string()),
            session_amr: Some(vec!["user".to_string()]),
            claim_release_policy: None,
            local_login_allowed: true,
            original_authentication: None,
        };
        assert!(!session_satisfies_stepup_requirements(
            &base_policy,
            &totp_req,
            false,
            &totp_decision,
            &local_passkey_non_mfa_session,
        ));
        let mut mfa_policy = base_policy;
        mfa_policy.passkey.multifactor_eligible = true;
        // Stale non-MFA passkey session fails closed when policy toggles multifactor_eligible=true.
        assert!(!session_satisfies_stepup_requirements(
            &mfa_policy,
            &totp_req,
            false,
            &totp_decision,
            &local_passkey_non_mfa_session,
        ));
        let local_passkey_mfa_session = AuthorizeSessionState {
            local_authentication: Some(passkey_mfa_auth),
            session_amr: Some(vec!["user".to_string(), "mfa".to_string()]),
            ..local_passkey_non_mfa_session
        };
        assert!(session_satisfies_stepup_requirements(
            &mfa_policy,
            &totp_req,
            false,
            &totp_decision,
            &local_passkey_mfa_session,
        ));

        // Omitted acr_values still enforces Environment minimum_profile on local sessions.
        let no_acr_req = request(None, None);
        let mut min_totp_policy = mfa_policy;
        min_totp_policy.minimum_profile =
            Some(aegaeon_pure::local_auth::policy::LocalAuthProfile::PasswordPlusTotp);
        let no_acr_pwd_decision = AuthorizeDecision {
            selected_acr: None,
            session_acr: Some("urn:pwd".to_string()),
            ..totp_decision
        };
        let local_pwd_session = AuthorizeSessionState {
            local_authentication: Some(pwd_auth),
            session_origin: Some(AuthenticationOrigin::Local),
            session_id: Some("sid-3".to_string()),
            set_cookie: None,
            auth_time_epoch_secs: 90,
            user_id: "user-1".to_string(),
            session_acr: Some("urn:pwd".to_string()),
            session_amr: Some(vec!["pwd".to_string()]),
            claim_release_policy: None,
            local_login_allowed: true,
            original_authentication: None,
        };
        assert!(!session_satisfies_stepup_requirements(
            &min_totp_policy,
            &no_acr_req,
            false,
            &no_acr_pwd_decision,
            &local_pwd_session,
        ));
        let no_acr_passkey_decision = AuthorizeDecision {
            selected_acr: None,
            session_acr: Some("urn:passkey".to_string()),
            ..no_acr_pwd_decision
        };
        assert!(session_satisfies_stepup_requirements(
            &min_totp_policy,
            &no_acr_req,
            false,
            &no_acr_passkey_decision,
            &local_passkey_mfa_session,
        ));
    }
}
