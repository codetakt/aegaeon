//! `/api/v1` `#315`-protected lost-last-factor recovery request inspection and
//! single-use enrollment permit issuance (`#572` Scope 3).
//!
//! Security properties:
//! - Both exact-`request_id` inspection and permit issuance require `#315`
//!   phishing-resistant management step-up (fail-closed disabled when `#315` is
//!   inactive; password-only management sessions, end-user self-service, and
//!   `#321` email password reset cannot issue or bypass permits).
//! - Strictly exact `request_id` lookup: no list endpoint and no account-name
//!   lookup exist. Lookup attempts per `(environment_id, administrator_id)` are
//!   rate-limited.
//! - Live `request_id` values are excluded from routine logs and redacted via
//!   SHA-256 in management control-plane audit records; `recovery_session_id`
//!   is NEVER selected or returned to operators.
//! - Permit expiry is `min(approved_at + permit_ttl, recovery_session_expires_at)`.

use axum::{
    extract::{Path, State},
    http::{
        header::{ETAG, IF_MATCH},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use std::num::NonZeroU32;
use uuid::Uuid;

use crate::local_credentials::factors::{
    AccountFactors, FactorError, FactorKind, RecoveryApproval,
};
use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::management::types::{
    IssueRecoveryPermitRequest, IssueRecoveryPermitResponse, RecoveryPermitPurpose,
    RecoveryRequestInspectionResponse,
};
use aegaeon_pure::local_auth::policy::MIN_RECOVERY_PERMIT_TTL_SECS;

use super::configuration_version_store::load_environment_policy_document_in_transaction;
use super::http_errors::management_database_error;
use super::step_up::require_strong_management_step_up;
use super::{
    begin_management_transaction, commit_management_transaction, error_response,
    load_locked_environment_mutation_context, management_db_pool, management_internal_error,
    management_single_header, parse_uuid_param, require_environment_lifecycle_scope,
    require_human_management_session_async, require_team_lifecycle_role_in_transaction,
    session_support, sha256_hex, transactions, write_management_control_plane_audit_event,
    AppState, ManagementControlPlaneAuditEvent, ManagementEnvironmentScope, RequestContext,
    TeamEnvironmentPath,
};

const IDENTITY_VERIFICATION_NOTE: &str =
    "Recovery-code possession is a supplemental indicator only and never lowers independent operator identity-verification requirements.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TeamEnvironmentRecoveryRequestPath {
    team_id: String,
    environment_id: String,
    request_id: String,
}

impl TeamEnvironmentRecoveryRequestPath {
    fn as_env_path(&self) -> TeamEnvironmentPath {
        TeamEnvironmentPath::from_raw(self.team_id.clone(), self.environment_id.clone())
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/teams/:teamId/environments/:environmentId/recovery-requests/:requestId",
            get(get_recovery_request_by_exact_id),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/recovery-requests/:requestId/permit",
            post(issue_recovery_permit),
        )
}

fn current_epoch_i64(http_request_id: &str) -> Result<i64, Response> {
    let now_u64 = crate::web::now_epoch_secs()
        .map_err(|_| management_internal_error(http_request_id, "System clock unavailable"))?;
    i64::try_from(now_u64).map_err(|_| management_internal_error(http_request_id, "Clock overflow"))
}

fn validate_reason<'a>(reason: &'a str, http_request_id: &str) -> Result<&'a str, Response> {
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "reason must be a non-empty string up to 1024 bytes without control characters",
            None,
            Some(http_request_id),
        ));
    }
    Ok(trimmed)
}

fn recovery_request_etag(inspection: &RecoveryRequestInspectionResponse) -> String {
    let canonical = format!(
        "env={};user={};issued={};exp={};pwd={};code={};notif={};permit={}",
        inspection.environment_id,
        inspection.end_user_id,
        inspection.issued_at_epoch_secs,
        inspection.recovery_session_expires_at_epoch_secs,
        inspection.password_verified,
        inspection.recovery_code_verified,
        inspection.notification_state,
        inspection.permit_issued,
    );
    format!("\"recovery-req-{}\"", sha256_hex(canonical.as_bytes()))
}

fn require_exact_if_match(
    headers: &HeaderMap,
    expected_etag: &str,
    http_request_id: &str,
) -> Result<(), Response> {
    let Some(supplied) =
        management_single_header(headers, IF_MATCH.as_str(), "If-Match", http_request_id)?
            .map(str::trim)
            .filter(|s| !s.is_empty())
    else {
        return Err(error_response(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match header is required",
            None,
            Some(http_request_id),
        ));
    };
    if supplied == "*" || supplied.starts_with("W/") || supplied != expected_etag {
        return Err(error_response(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "If-Match ETag did not match the current recovery request state",
            None,
            Some(http_request_id),
        ));
    }
    Ok(())
}

async fn enforce_lookup_rate_limit(
    state: &AppState,
    environment_id: Uuid,
    administrator_id: Uuid,
    http_request_id: &str,
) -> Result<(), Response> {
    let keys = vec![
        format!("recovery-lookup:env:{environment_id}"),
        format!("recovery-lookup:admin:{environment_id}:{administrator_id}"),
    ];
    let allowed = state
        .management
        .recovery_lookup_limiter
        .clone()
        .try_check_all_async(keys)
        .await
        .map_err(|_| {
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Recovery request lookup rate limiter unavailable",
                None,
                Some(http_request_id),
            )
        })?;
    if !allowed {
        return Err(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many recovery request lookup attempts",
            None,
            Some(http_request_id),
        ));
    }
    Ok(())
}

async fn load_exact_recovery_request_inspection<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    environment_id: Uuid,
    recovery_request_id: Uuid,
    now_epoch_secs: i64,
    http_request_id: &str,
    lock: bool,
) -> Result<RecoveryRequestInspectionResponse, Response> {
    // Notice: recovery_session_id is intentionally omitted from SELECT and
    // recovery_request_id is never logged on failure or success.
    let read = "SELECT r.end_user_id,
                u.subject,
                r.issued_at,
                r.recovery_session_expires_at,
                r.password_verified,
                r.recovery_code_verified,
                r.notification_state,
                EXISTS(
                    SELECT 1 FROM aegaeon.end_user_recovery_permits p
                    WHERE p.environment_id = r.environment_id
                      AND p.end_user_id = r.end_user_id
                      AND p.request_id = r.request_id
                ) AS permit_issued
         FROM aegaeon.end_user_recovery_requests r
         JOIN aegaeon.end_users u
           ON u.environment_id = r.environment_id AND u.id = r.end_user_id
         WHERE r.environment_id = $1
           AND r.request_id = $2
           AND r.closed_at IS NULL
           AND r.issued_at <= $3
           AND $3 < r.recovery_session_expires_at
           AND u.status = 'ACTIVE'";
    let sql = if lock {
        format!("{read} FOR UPDATE OF r,u")
    } else {
        read.to_owned()
    };
    let row = sqlx::query(&sql)
        .bind(environment_id)
        .bind(recovery_request_id)
        .bind(now_epoch_secs)
        .fetch_optional(executor)
        .await
        .map_err(|e| {
            management_database_error(
                http_request_id,
                &e,
                "Failed to query pending recovery request",
            )
        })?
        .ok_or_else(|| {
            error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Active pending recovery request not found",
                None,
                Some(http_request_id),
            )
        })?;

    let end_user_id: Uuid = row
        .try_get("end_user_id")
        .map_err(|_| management_internal_error(http_request_id, "Invalid end_user_id"))?;
    Ok(RecoveryRequestInspectionResponse {
        environment_id: environment_id.to_string(),
        end_user_id: end_user_id.to_string(),
        subject: row
            .try_get("subject")
            .map_err(|_| management_internal_error(http_request_id, "Invalid subject"))?,
        issued_at_epoch_secs: row
            .try_get("issued_at")
            .map_err(|_| management_internal_error(http_request_id, "Invalid issued_at"))?,
        recovery_session_expires_at_epoch_secs: row
            .try_get("recovery_session_expires_at")
            .map_err(|_| {
                management_internal_error(http_request_id, "Invalid recovery_session_expires_at")
            })?,
        password_verified: row
            .try_get("password_verified")
            .map_err(|_| management_internal_error(http_request_id, "Invalid password_verified"))?,
        recovery_code_verified: row.try_get("recovery_code_verified").map_err(|_| {
            management_internal_error(http_request_id, "Invalid recovery_code_verified")
        })?,
        notification_state: row.try_get("notification_state").map_err(|_| {
            management_internal_error(http_request_id, "Invalid notification_state")
        })?,
        permit_issued: row
            .try_get("permit_issued")
            .map_err(|_| management_internal_error(http_request_id, "Invalid permit_issued"))?,
        identity_verification_note: IDENTITY_VERIFICATION_NOTE.to_string(),
    })
}

async fn get_recovery_request_by_exact_id(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentRecoveryRequestPath>,
) -> Response {
    let http_req_id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, http_req_id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_human_management_session_async(&state, &headers, http_req_id).await
    {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    let env_path = params.as_env_path();
    let scope = match require_environment_lifecycle_scope(
        pool,
        &env_path,
        &session,
        http_req_id,
        "Insufficient permissions to inspect end-user recovery requests",
    )
    .await
    {
        Ok(scope) => scope,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_lookup_rate_limit(
        &state,
        scope.environment,
        session.administrator_id,
        http_req_id,
    )
    .await
    {
        return resp;
    }
    if let Err(resp) = require_strong_management_step_up(
        &state,
        &headers,
        &session,
        LocalAuthManagementAction::RecoveryRequestsRead,
        scope.environment,
        http_req_id,
    ) {
        return resp;
    }
    let recovery_request_id = match parse_uuid_param(&params.request_id, "requestId", http_req_id) {
        Ok(id) if !id.is_nil() => id,
        Ok(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "requestId must not be nil",
                None,
                Some(http_req_id),
            )
        }
        Err(resp) => return resp,
    };
    let now = match current_epoch_i64(http_req_id) {
        Ok(now) => now,
        Err(resp) => return resp,
    };

    let inspection = match load_exact_recovery_request_inspection(
        pool,
        scope.environment,
        recovery_request_id,
        now,
        http_req_id,
        false,
    )
    .await
    {
        Ok(inspection) => inspection,
        Err(resp) => return resp,
    };
    let etag_str = recovery_request_etag(&inspection);
    let Ok(etag) = HeaderValue::from_str(&etag_str) else {
        return management_internal_error(http_req_id, "Failed to construct recovery ETag");
    };
    (StatusCode::OK, [(ETAG, etag)], Json(inspection)).into_response()
}

async fn issue_recovery_permit(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentRecoveryRequestPath>,
    Json(req): Json<IssueRecoveryPermitRequest>,
) -> Response {
    let http_req_id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, http_req_id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_human_management_session_async(&state, &headers, http_req_id).await
    {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match issue_recovery_permit_inner(&state, pool, &headers, &params, &session, &req, http_req_id)
        .await
    {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(resp) => resp,
    }
}

async fn issue_recovery_permit_inner(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentRecoveryRequestPath,
    session: &super::state::ManagementSession,
    req: &IssueRecoveryPermitRequest,
    http_req_id: &str,
) -> Result<IssueRecoveryPermitResponse, Response> {
    let reason = validate_reason(&req.reason, http_req_id)?;
    let env_path = params.as_env_path();
    let scope = require_environment_lifecycle_scope(
        pool,
        &env_path,
        session,
        http_req_id,
        "Insufficient permissions to issue end-user recovery permits",
    )
    .await?;
    enforce_lookup_rate_limit(
        state,
        scope.environment,
        session.administrator_id,
        http_req_id,
    )
    .await?;

    let recovery_request_id = validated_recovery_request_id(&params.request_id, http_req_id)?;
    let mut conn = transactions::connection(pool, http_req_id).await?;
    let mut tx = begin_management_transaction(&mut conn, http_req_id).await?;
    let scope =
        lock_recovery_permit_authorization(&mut tx, state, headers, session, scope, http_req_id)
            .await?;
    // Require #315 before inspecting exact-request state. All management
    // authorization locks remain held through the mutation and both audits.
    let step_up = require_strong_management_step_up(
        state,
        headers,
        session,
        LocalAuthManagementAction::RecoveryPermitsIssue,
        scope.environment,
        http_req_id,
    )?;
    let now = super::local_auth_trust::locked_epoch(&mut tx, http_req_id).await?;
    // Resolve only the exact request's account, then take the common writer
    // lock before locking its recovery request. Self-service writers take this
    // same account -> request order.
    let (end_user_uuid, inspection) = lock_recovery_permit_request(
        &mut tx,
        pool,
        scope.environment,
        recovery_request_id,
        now,
        http_req_id,
    )
    .await?;
    require_unissued_recovery_permit(headers, &inspection, http_req_id)?;

    let permit_ttl = resolve_requested_permit_ttl(
        &mut tx,
        scope.environment,
        req.permit_ttl_seconds,
        http_req_id,
    )
    .await?;
    let now = super::local_auth_trust::locked_epoch(&mut tx, http_req_id).await?;
    require_current_permit(
        now,
        inspection.recovery_session_expires_at_epoch_secs,
        http_req_id,
    )?;
    let (approved_at_epoch_secs, expires_at_epoch_secs) = approve_and_read_recovery_permit(
        &mut tx,
        pool,
        scope.environment,
        end_user_uuid,
        recovery_request_id,
        (req.purpose, now, permit_ttl),
        RecoveryApproval {
            administrator_id: session.administrator_id,
            evidence_id: step_up.evidence_id,
        },
        http_req_id,
    )
    .await?;

    record_recovery_permit_audit(
        &mut tx,
        scope,
        session.administrator_id,
        end_user_uuid,
        recovery_request_id,
        (&step_up.evidence_id, req.purpose, reason),
        (approved_at_epoch_secs, expires_at_epoch_secs, http_req_id),
    )
    .await?;
    session_support::confirm_current_session(&mut tx, state, headers, session, http_req_id).await?;
    require_current_permit(
        super::local_auth_trust::locked_epoch(&mut tx, http_req_id).await?,
        expires_at_epoch_secs,
        http_req_id,
    )?;
    let commit = commit_management_transaction(tx, http_req_id).await;
    transactions::finish(commit, conn, http_req_id).await?;

    Ok(IssueRecoveryPermitResponse {
        environment_id: scope.environment.to_string(),
        end_user_id: end_user_uuid.to_string(),
        purpose: req.purpose,
        approved_at_epoch_secs,
        expires_at_epoch_secs,
        approval_evidence_id: step_up.evidence_id.to_string(),
    })
}

fn require_current_permit(now: i64, expires: i64, request_id: &str) -> Result<(), Response> {
    if now >= expires {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "Active pending recovery request not found",
            None,
            Some(request_id),
        ));
    }
    Ok(())
}

fn validated_recovery_request_id(raw: &str, http_req_id: &str) -> Result<Uuid, Response> {
    let recovery_request_id = parse_uuid_param(raw, "requestId", http_req_id)?;
    if recovery_request_id.is_nil() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "requestId must not be nil",
            None,
            Some(http_req_id),
        ));
    }
    Ok(recovery_request_id)
}

fn require_unissued_recovery_permit(
    headers: &HeaderMap,
    inspection: &RecoveryRequestInspectionResponse,
    http_req_id: &str,
) -> Result<(), Response> {
    require_exact_if_match(headers, &recovery_request_etag(inspection), http_req_id)?;
    if inspection.permit_issued {
        return Err(error_response(
            StatusCode::CONFLICT,
            "permit_already_issued",
            "A single-use recovery permit has already been issued for this recovery request",
            None,
            Some(http_req_id),
        ));
    }

    Ok(())
}

async fn lock_recovery_permit_authorization(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    headers: &HeaderMap,
    session: &super::state::ManagementSession,
    scope: ManagementEnvironmentScope,
    http_req_id: &str,
) -> Result<ManagementEnvironmentScope, Response> {
    require_team_lifecycle_role_in_transaction(
        tx,
        scope.team,
        session,
        http_req_id,
        "Insufficient permissions to issue end-user recovery permits",
    )
    .await?;
    let scope =
        load_locked_environment_mutation_context(tx, scope.team, scope.environment, http_req_id)
            .await?
            .scope;
    session_support::confirm_current_session(tx, state, headers, session, http_req_id).await?;
    Ok(scope)
}

async fn lock_recovery_permit_request(
    tx: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    environment: Uuid,
    recovery_request_id: Uuid,
    now: i64,
    http_req_id: &str,
) -> Result<(Uuid, RecoveryRequestInspectionResponse), Response> {
    let initial = load_exact_recovery_request_inspection(
        &mut **tx,
        environment,
        recovery_request_id,
        now,
        http_req_id,
        false,
    )
    .await?;
    let end_user_uuid = parse_uuid_param(&initial.end_user_id, "endUserId", http_req_id)?;
    AccountFactors::new(pool.clone(), environment, end_user_uuid)
        .lock_account_on(tx)
        .await
        .map_err(|err| match err {
            FactorError::Invalid => error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Active pending recovery request not found",
                None,
                Some(http_req_id),
            ),
            _ => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Factor recovery store temporarily unavailable",
                None,
                Some(http_req_id),
            ),
        })?;
    let inspection = load_exact_recovery_request_inspection(
        &mut **tx,
        environment,
        recovery_request_id,
        now,
        http_req_id,
        true,
    )
    .await?;
    if inspection.end_user_id != end_user_uuid.to_string() {
        return Err(management_internal_error(
            http_req_id,
            "Recovery account changed",
        ));
    }
    Ok((end_user_uuid, inspection))
}

async fn resolve_requested_permit_ttl(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    supplied_ttl: Option<u32>,
    http_req_id: &str,
) -> Result<NonZeroU32, Response> {
    sqlx::query(
        "SELECT environment_id FROM aegaeon.environment_policies WHERE environment_id=$1 FOR SHARE",
    )
    .bind(environment_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| management_database_error(http_req_id, &e, "Failed to lock recovery policy"))?;
    let policy_doc =
        load_environment_policy_document_in_transaction(tx, environment_id, http_req_id).await?;
    let local_policy = policy_doc.try_effective_local_auth_policy().map_err(|_| {
        management_internal_error(http_req_id, "Invalid local authentication policy")
    })?;
    let max_permit_ttl_u64 = local_policy.recovery_lockout.recovery_permit_ttl_secs;
    let selected_ttl_u32 = match supplied_ttl {
        Some(supplied) => {
            let supplied_u64 = u64::from(supplied);
            if supplied_u64 < MIN_RECOVERY_PERMIT_TTL_SECS || supplied_u64 > max_permit_ttl_u64 {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!(
                        "permitTtlSeconds must be between {MIN_RECOVERY_PERMIT_TTL_SECS} and Environment recoveryPermitTtlSeconds ({max_permit_ttl_u64})"
                    ),
                    None,
                    Some(http_req_id),
                ));
            }
            supplied
        }
        None => u32::try_from(max_permit_ttl_u64).map_err(|_| {
            management_internal_error(http_req_id, "Configured permit TTL overflow")
        })?,
    };
    NonZeroU32::new(selected_ttl_u32)
        .ok_or_else(|| management_internal_error(http_req_id, "Zero permit TTL"))
}

#[expect(
    clippy::too_many_arguments,
    reason = "caller-owned transaction, exact request, authenticated scope and approval evidence"
)]
async fn approve_and_read_recovery_permit(
    tx: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    environment_id: Uuid,
    end_user_uuid: Uuid,
    recovery_request_id: Uuid,
    timing: (RecoveryPermitPurpose, i64, NonZeroU32),
    approval: RecoveryApproval,
    http_req_id: &str,
) -> Result<(i64, i64), Response> {
    let account = AccountFactors::new(pool.clone(), environment_id, end_user_uuid);
    let factor_kind = match timing.0 {
        RecoveryPermitPurpose::Webauthn => FactorKind::WebAuthn,
        RecoveryPermitPurpose::Totp => FactorKind::Totp,
    };
    account
        .approve_in_tx(
            tx,
            recovery_request_id,
            factor_kind,
            timing.1,
            timing.2,
            approval,
        )
        .await
        .map_err(|err| match err {
            FactorError::Invalid => error_response(
                StatusCode::CONFLICT,
                "recovery_request_not_approvable",
                "Recovery request is expired, closed, already permitted, or awaiting contact notification completion",
                None,
                Some(http_req_id),
            ),
            _ => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Factor recovery store temporarily unavailable",
                None,
                Some(http_req_id),
            ),
        })
}

async fn record_recovery_permit_audit(
    tx: &mut Transaction<'_, Postgres>,
    scope: super::ManagementEnvironmentScope,
    administrator_id: Uuid,
    end_user_uuid: Uuid,
    recovery_request_id: Uuid,
    approval_meta: (&Uuid, RecoveryPermitPurpose, &str),
    timestamps: (i64, i64, &str),
) -> Result<(), Response> {
    let http_req_id = timestamps.2;
    let redacted_req_hash = sha256_hex(recovery_request_id.as_bytes());
    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope,
            administrator_id,
            request_id: http_req_id,
            event_type: "management.localAuthRecoveryPermit.issued.v1",
            target_type: "END_USER",
            target_id: end_user_uuid.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::RecoveryPermitsIssue.id(),
                "approvalEvidenceId": approval_meta.0.to_string(),
                "requestIdSha256": redacted_req_hash,
                "purpose": match approval_meta.1 {
                    RecoveryPermitPurpose::Webauthn => "webauthn",
                    RecoveryPermitPurpose::Totp => "totp",
                },
                "approvedAtEpochSecs": timestamps.0,
                "expiresAtEpochSecs": timestamps.1,
                "reason": approval_meta.2,
            }),
        },
    )
    .await
}
