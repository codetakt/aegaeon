//! Admission and audit helpers for the native TOTP boundary.
use super::{pending::Pending, Action, AppState, Incarnation, LocalCredentialAuthority, Purpose};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::local_credentials::factors::FactorError;
use crate::web::local_auth_audit::{write_local_auth_audit, LocalAuthAuditEvent};
use axum::response::Response;
use http::{header, HeaderMap, HeaderValue};
use std::time::Duration;

pub(super) fn strict_cookie(response: &mut Response, name: &str, value: &str) {
    let cookie =
        format!("{name}={value}; Path=/auth; HttpOnly; Secure; SameSite=Strict; Max-Age=300");
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

pub(super) fn first_enrollment_allowed(state: &AppState) -> bool {
    // A password-only enrollment ceremony is not a way around an already
    // enforced MFA minimum. Invitation/recovery permits have their own owner.
    let Ok(policy) = state.cfg.try_effective_local_auth_policy() else {
        return false;
    };
    super::super::local_password_session_acr_with_policy(&policy, None).is_ok()
}

/// The caller holds the account lock and has checked the ACTIVE password.
/// Lock the policy row until the retirement commits. A NULL document uses
/// the runtime configuration. Neither stale replicas nor unreadable data
/// may authorize removal of the last usable sign-in method.
pub(super) async fn require_remaining_method(
    db: &mut sqlx::PgConnection,
    state: &AppState,
    environment: uuid::Uuid,
) -> Result<(), FactorError> {
    use crate::policy::local_authentication::LocalAuthenticationPolicy;
    use sqlx::Row;
    // Use the activation lock order. A missing or stale projection is a
    // storage failure, distinct from an explicitly unconfigured local policy.
    let version: uuid::Uuid = sqlx::query_scalar(
        "SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=$1 FOR SHARE",
    )
    .bind(environment)
    .fetch_one(&mut *db)
    .await?;
    let row = sqlx::query(
        "SELECT local_authentication, acr_values_supported, local_password_acr
           FROM aegaeon.environment_policies
          WHERE environment_id=$1 AND configuration_version_id=$2 FOR SHARE",
    )
    .bind(environment)
    .bind(version)
    .fetch_one(db)
    .await?;
    let runtime = state
        .cfg
        .try_effective_local_auth_policy()
        .map_err(|_| FactorError::Unavailable)?;
    let configured: Option<sqlx::types::Json<LocalAuthenticationPolicy>> =
        row.try_get("local_authentication")?;
    if let Some(sqlx::types::Json(document)) = configured {
        let supported: Vec<String> = row.try_get("acr_values_supported")?;
        let password_acr: Option<String> = row.try_get("local_password_acr")?;
        let policy = document
            .validate(&supported, password_acr.as_deref())
            .map_err(|_| FactorError::Unavailable)?;
        super::super::local_password_session_acr_with_policy(&policy, None)
            .map_err(|_| FactorError::RetirementDenied)?;
    }
    super::super::local_password_session_acr_with_policy(&runtime, None)
        .map(|_| ())
        .map_err(|_| FactorError::RetirementDenied)
}

async fn account_flag(
    state: &AppState,
    authority: &LocalCredentialAuthority,
    query: &str,
    now: i64,
) -> Result<bool, ()> {
    let mut connection = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| ())?;
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        sqlx::query_scalar(query)
            .bind(authority.environment_id())
            .bind(authority.end_user_id())
            .bind(now)
            .fetch_one(connection.as_mut().map_err(|_| ())?)
            .await
            .map_err(|_| ())
    })
    .await
    .map_err(|_| ())
    .and_then(|r| r);
    connection.release().await;
    result
}

pub(super) async fn has_history(
    state: &AppState,
    authority: &LocalCredentialAuthority,
) -> Result<bool, ()> {
    account_flag(state, authority,
        "SELECT (EXISTS(SELECT FROM aegaeon.end_user_totp_factors WHERE environment_id=$1 AND end_user_id=$2)
         OR EXISTS(SELECT FROM aegaeon.end_user_retired_factor_ids WHERE end_user_id=$2 AND factor_kind='totp'))
         AND $3::bigint >= 0", 0).await
}

pub(super) async fn is_locked(
    state: &AppState,
    authority: &LocalCredentialAuthority,
    now: i64,
) -> Result<bool, ()> {
    account_flag(
        state,
        authority,
        "SELECT EXISTS(SELECT FROM aegaeon.end_user_totp_replay_state
         WHERE environment_id=$1 AND end_user_id=$2 AND locked_until > $3)",
        now,
    )
    .await
}

pub(super) async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    pending: &Pending,
    event: &'static str,
    outcome: &'static str,
) -> Result<(), ()> {
    let environment =
        crate::local_credentials::load_runtime_environment_context(&state.db_pool, &state.issuer)
            .await
            .map_err(|_| ())?
            .ok_or(())?;
    if environment.environment_id != pending.password.environment_id() {
        return Err(());
    }
    let target = pending.password.end_user_id().to_string();
    write_local_auth_audit(
        &state.db_pool,
        LocalAuthAuditEvent {
            environment: &environment,
            event_type: event,
            outcome,
            severity: if outcome == "success" { "info" } else { "warn" },
            actor_type: "end_user",
            actor_id: Some(pending.password.subject()),
            target_type: "end_user",
            target_id: Some(&target),
            request_id: &super::super::request_id_from_headers(headers),
            data: serde_json::json!({"factor": "totp"}),
        },
    )
    .await
    .map_err(|_| ())
}

pub(super) async fn audit_result(
    state: &AppState,
    headers: &HeaderMap,
    pending: &Pending,
    action: Action,
    result: &Result<Option<Incarnation>, FactorError>,
    now: i64,
) -> Result<(), ()> {
    if result.is_ok() && matches!(action, Action::Confirm | Action::Revoke) {
        // These events committed atomically with the factor and replay floor.
        return Ok(());
    }
    let event = if result.is_err() {
        audit(
            state,
            headers,
            pending,
            "auth.local.totp.failed.v1",
            "failure",
        )
        .await?;
        if is_locked(state, &pending.password, now).await? {
            "auth.local.totp.locked.v1"
        } else {
            return Ok(());
        }
    } else {
        match action {
            Action::Confirm if pending.purpose == Purpose::Rotate => "auth.local.totp.rotated.v1",
            Action::Confirm => "auth.local.totp.enrolled.v1",
            Action::Revoke => "auth.local.totp.revoked.v1",
            Action::Enroll => "auth.local.totp.prepared.v1",
            Action::Verify | Action::Rotate => "auth.local.totp.verified.v1",
        }
    };
    audit(
        state,
        headers,
        pending,
        event,
        if result.is_ok() { "success" } else { "denied" },
    )
    .await
}

pub(super) async fn failed_attempt(
    state: &AppState,
    headers: &HeaderMap,
    pending: Pending,
    now: i64,
) -> Response {
    use crate::web::presentation::LocalMessage;
    use http::StatusCode;
    let locked = match is_locked(state, &pending.password, now).await {
        Ok(locked) => locked,
        Err(()) => return super::failure(state, headers, StatusCode::SERVICE_UNAVAILABLE),
    };
    super::page(
        state,
        headers,
        pending,
        if locked {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::UNAUTHORIZED
        },
        Some(if locked {
            LocalMessage::TooManyAttempts
        } else {
            LocalMessage::TotpInvalidCode
        }),
    )
    .await
}
