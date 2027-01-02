//! `/api/v1` end-user WebAuthn / TOTP factor metadata inspection and emergency
//! two-axis revocation (`#572` Scope 3).
//!
//! No `#315` management step-up is required so incident containment remains
//! available (`#316`). Queries select strictly the non-secret metadata columns
//! granted to least-privilege management roles in `provision-runtime.sql`,
//! never reading `public_key`, `x5c`, `encrypted_seed`, `verifier`, or
//! resetting `end_user_totp_replay_state`.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::local_credentials::factors::{
    retire_account_factors, AccountFactors, FactorError, FactorKind, Incarnation,
};
use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::management::types::{
    EndUserRecoveryCodeInventorySummary, EndUserTotpFactorMetadata, EndUserWebAuthnFactorMetadata,
    RevokeAllEndUserFactorsRequest, RevokeEndUserFactorRequest, UserLocalFactorsResponse,
};

use super::http_errors::management_database_error;
use super::{
    begin_management_transaction, commit_management_transaction, error_response, etagged_json,
    load_locked_environment_mutation_context, load_managed_user_identity, management_db_pool,
    management_internal_error, parse_uuid_param, require_environment_lifecycle_scope,
    require_human_management_session_async, require_team_lifecycle_role_in_transaction,
    require_user_id_param, require_user_management_context, session_support, sha256_hex,
    transactions, write_management_control_plane_audit_event, AppState,
    ManagementControlPlaneAuditEvent, ManagementEnvironmentScope, RequestContext,
    TeamEnvironmentPath, TeamEnvironmentUserPath,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TeamEnvironmentUserFactorPath {
    team_id: String,
    environment_id: String,
    user_id: String,
    factor_id: String,
}

impl TeamEnvironmentUserFactorPath {
    fn as_env_path(&self) -> TeamEnvironmentPath {
        TeamEnvironmentPath::from_raw(self.team_id.clone(), self.environment_id.clone())
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/teams/:teamId/environments/:environmentId/users/:userId/factors",
            get(get_user_local_factors),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/users/:userId/factors/webauthn/:factorId/revoke",
            post(revoke_user_webauthn_factor),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/users/:userId/factors/totp/:factorId/revoke",
            post(revoke_user_totp_factor),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/users/:userId/factors/revokeAll",
            post(revoke_all_user_local_factors),
        )
}

fn validate_reason<'a>(reason: &'a str, request_id: &str) -> Result<&'a str, Response> {
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "reason must be a non-empty string up to 1024 bytes without control characters",
            None,
            Some(request_id),
        ));
    }
    Ok(trimmed)
}

fn current_epoch_i64(request_id: &str) -> Result<i64, Response> {
    let now_u64 = crate::web::now_epoch_secs()
        .map_err(|_| management_internal_error(request_id, "System clock unavailable"))?;
    i64::try_from(now_u64).map_err(|_| management_internal_error(request_id, "Clock overflow"))
}

async fn get_user_local_factors(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentUserPath>,
) -> Response {
    let id = ctx.request_id.as_str();
    let context = match require_user_management_context(&state, &headers, &params, id).await {
        Ok(context) => context,
        Err(resp) => return resp,
    };
    let user_id = match require_user_id_param(&params, id) {
        Ok(uid) => uid,
        Err(resp) => return resp,
    };
    if let Err(resp) = load_managed_user_identity(
        &context.pool,
        context.team_id,
        context.environment_id,
        user_id,
        id,
    )
    .await
    {
        return resp;
    }

    match load_user_local_factors_response(&context.pool, context.environment_id, user_id, id).await
    {
        Ok(body) => etagged_json(body, id),
        Err(resp) => resp,
    }
}

pub(super) async fn load_user_local_factors_response(
    pool: &PgPool,
    environment_id: Uuid,
    user_id: Uuid,
    request_id: &str,
) -> Result<UserLocalFactorsResponse, Response> {
    let webauthn_credentials =
        load_webauthn_factor_metadata(pool, environment_id, user_id, request_id).await?;
    let totp_factors = load_totp_factor_metadata(pool, environment_id, user_id, request_id).await?;
    let recovery_codes =
        load_recovery_code_inventory_summary(pool, environment_id, user_id, request_id).await?;
    Ok(UserLocalFactorsResponse {
        user_id: user_id.to_string(),
        webauthn_credentials,
        totp_factors,
        recovery_codes,
    })
}

async fn load_webauthn_factor_metadata(
    pool: &PgPool,
    environment_id: Uuid,
    user_id: Uuid,
    request_id: &str,
) -> Result<Vec<EndUserWebAuthnFactorMetadata>, Response> {
    let webauthn_rows = sqlx::query(
        "SELECT id, credential_id, cose_algorithm, sign_count, backup_eligible, backup_state,
                aaguid, requested_conveyance, registered_at, security_revision, revoked_at
         FROM aegaeon.end_user_webauthn_credentials
         WHERE environment_id = $1 AND end_user_id = $2
         ORDER BY registered_at ASC, id ASC",
    )
    .bind(environment_id)
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read WebAuthn factors"))?;

    let mut webauthn_credentials = Vec::with_capacity(webauthn_rows.len());
    for row in webauthn_rows {
        let id: Uuid = row
            .try_get("id")
            .map_err(|_| management_internal_error(request_id, "Invalid WebAuthn factor id"))?;
        let cred_id: Vec<u8> = row
            .try_get("credential_id")
            .map_err(|_| management_internal_error(request_id, "Invalid credential_id"))?;
        let cose_alg: i16 = row
            .try_get("cose_algorithm")
            .map_err(|_| management_internal_error(request_id, "Invalid cose_algorithm"))?;
        let aaguid_bytes: Vec<u8> = row
            .try_get("aaguid")
            .map_err(|_| management_internal_error(request_id, "Invalid aaguid"))?;
        let aaguid = Uuid::from_slice(&aaguid_bytes)
            .map_err(|_| management_internal_error(request_id, "Invalid aaguid length"))?
            .hyphenated()
            .to_string();
        let revoked_at: Option<i64> = row
            .try_get("revoked_at")
            .map_err(|_| management_internal_error(request_id, "Invalid revoked_at"))?;
        webauthn_credentials.push(EndUserWebAuthnFactorMetadata {
            id: id.to_string(),
            credential_id_sha256: sha256_hex(&cred_id),
            cose_algorithm: i32::from(cose_alg),
            sign_count: row
                .try_get("sign_count")
                .map_err(|_| management_internal_error(request_id, "Invalid sign_count"))?,
            backup_eligible: row
                .try_get("backup_eligible")
                .map_err(|_| management_internal_error(request_id, "Invalid backup_eligible"))?,
            backup_state: row
                .try_get("backup_state")
                .map_err(|_| management_internal_error(request_id, "Invalid backup_state"))?,
            aaguid,
            requested_conveyance: row.try_get("requested_conveyance").map_err(|_| {
                management_internal_error(request_id, "Invalid requested_conveyance")
            })?,
            registered_at_epoch_secs: row
                .try_get("registered_at")
                .map_err(|_| management_internal_error(request_id, "Invalid registered_at"))?,
            security_revision: row
                .try_get("security_revision")
                .map_err(|_| management_internal_error(request_id, "Invalid security_revision"))?,
            status: if revoked_at.is_some() {
                "REVOKED".to_string()
            } else {
                "ACTIVE".to_string()
            },
            revoked_at_epoch_secs: revoked_at,
        });
    }
    Ok(webauthn_credentials)
}

async fn load_totp_factor_metadata(
    pool: &PgPool,
    environment_id: Uuid,
    user_id: Uuid,
    request_id: &str,
) -> Result<Vec<EndUserTotpFactorMetadata>, Response> {
    let totp_rows = sqlx::query(
        "SELECT id, algorithm, envelope_version, wrapping_key_id, security_revision, revoked_at
         FROM aegaeon.end_user_totp_factors
         WHERE environment_id = $1 AND end_user_id = $2
         ORDER BY id ASC",
    )
    .bind(environment_id)
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read TOTP factors"))?;

    let mut totp_factors = Vec::with_capacity(totp_rows.len());
    for row in totp_rows {
        let id: Uuid = row
            .try_get("id")
            .map_err(|_| management_internal_error(request_id, "Invalid TOTP factor id"))?;
        let wrapping_key_id: Uuid = row
            .try_get("wrapping_key_id")
            .map_err(|_| management_internal_error(request_id, "Invalid wrapping_key_id"))?;
        let revoked_at: Option<i64> = row
            .try_get("revoked_at")
            .map_err(|_| management_internal_error(request_id, "Invalid TOTP revoked_at"))?;
        totp_factors.push(EndUserTotpFactorMetadata {
            id: id.to_string(),
            algorithm: row
                .try_get("algorithm")
                .map_err(|_| management_internal_error(request_id, "Invalid TOTP algorithm"))?,
            envelope_version: row.try_get("envelope_version").map_err(|_| {
                management_internal_error(request_id, "Invalid TOTP envelope_version")
            })?,
            wrapping_key_id: wrapping_key_id.to_string(),
            security_revision: row.try_get("security_revision").map_err(|_| {
                management_internal_error(request_id, "Invalid TOTP security_revision")
            })?,
            status: if revoked_at.is_some() {
                "REVOKED".to_string()
            } else {
                "ACTIVE".to_string()
            },
            revoked_at_epoch_secs: revoked_at,
        });
    }
    Ok(totp_factors)
}

async fn load_recovery_code_inventory_summary(
    pool: &PgPool,
    environment_id: Uuid,
    user_id: Uuid,
    request_id: &str,
) -> Result<EndUserRecoveryCodeInventorySummary, Response> {
    let code_rows = sqlx::query(
        "SELECT redeemed_at, revoked_at
         FROM aegaeon.end_user_recovery_codes
         WHERE environment_id = $1 AND end_user_id = $2",
    )
    .bind(environment_id)
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read recovery codes"))?;

    let mut active_count = 0u32;
    let mut redeemed_count = 0u32;
    let mut revoked_count = 0u32;
    for row in code_rows {
        let redeemed: Option<i64> = row.try_get("redeemed_at").map_err(|_| {
            management_internal_error(request_id, "Invalid recovery code redeemed_at")
        })?;
        let revoked: Option<i64> = row.try_get("revoked_at").map_err(|_| {
            management_internal_error(request_id, "Invalid recovery code revoked_at")
        })?;
        if redeemed.is_some() {
            redeemed_count = redeemed_count.saturating_add(1);
        } else if revoked.is_some() {
            revoked_count = revoked_count.saturating_add(1);
        } else {
            active_count = active_count.saturating_add(1);
        }
    }
    Ok(EndUserRecoveryCodeInventorySummary {
        active_count,
        redeemed_count,
        revoked_count,
    })
}

async fn revoke_user_webauthn_factor(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentUserFactorPath>,
    Json(req): Json<RevokeEndUserFactorRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_human_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match revoke_single_factor_inner(
        &state,
        pool,
        &headers,
        &params,
        &session,
        FactorKind::WebAuthn,
        &req,
        id,
    )
    .await
    {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(resp) => resp,
    }
}

async fn revoke_user_totp_factor(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentUserFactorPath>,
    Json(req): Json<RevokeEndUserFactorRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_human_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match revoke_single_factor_inner(
        &state,
        pool,
        &headers,
        &params,
        &session,
        FactorKind::Totp,
        &req,
        id,
    )
    .await
    {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(resp) => resp,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "revocation binds authenticated management scope, target user/factor, revision guard, and audit"
)]
async fn revoke_single_factor_inner(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentUserFactorPath,
    session: &super::state::ManagementSession,
    kind: FactorKind,
    req: &RevokeEndUserFactorRequest,
    request_id: &str,
) -> Result<UserLocalFactorsResponse, Response> {
    let reason = validate_reason(&req.reason, request_id)?;
    if req.expected_security_revision < 1 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expectedSecurityRevision must be >= 1",
            None,
            Some(request_id),
        ));
    }
    let user_id = parse_uuid_param(&params.user_id, "userId", request_id)?;
    let factor_id = parse_uuid_param(&params.factor_id, "factorId", request_id)?;
    let env_path = params.as_env_path();
    let scope: ManagementEnvironmentScope = require_environment_lifecycle_scope(
        pool,
        &env_path,
        session,
        request_id,
        "Insufficient permissions to revoke end-user factors",
    )
    .await?;
    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions to revoke end-user factors",
    )
    .await?;
    let scope = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?
    .scope;
    // Hold all management scope/session locks through mutation and audit.
    session_support::confirm_current_session(&mut tx, state, headers, session, request_id).await?;
    let now = current_epoch_i64(request_id)?;
    let factors = AccountFactors::new(pool.clone(), scope.environment, user_id);
    factors
        .revoke_in_tx(
            &mut tx,
            kind,
            Incarnation {
                id: factor_id,
                revision: req.expected_security_revision,
            },
            now,
        )
        .await
        .map_err(|err| match err {
            FactorError::Invalid => error_response(
                StatusCode::CONFLICT,
                "factor_state_conflict",
                "Active factor with matching expectedSecurityRevision was not found for this active end-user",
                None,
                Some(request_id),
            ),
            _ => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Factor store temporarily unavailable",
                None,
                Some(request_id),
            ),
        })?;
    let kind_name = match kind {
        FactorKind::WebAuthn => "webauthn",
        FactorKind::Totp => "totp",
    };
    write_management_control_plane_audit_event(
        &mut tx,
        ManagementControlPlaneAuditEvent {
            scope,
            administrator_id: session.administrator_id,
            request_id,
            event_type: "management.endUserFactor.revoked.v1",
            target_type: "END_USER",
            target_id: user_id.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::FactorsRevoke.id(),
                "factorKind": kind_name,
                "factorId": factor_id.to_string(),
                "previousSecurityRevision": req.expected_security_revision,
                "reason": reason,
            }),
        },
    )
    .await?;
    session_support::confirm_current_session(&mut tx, state, headers, session, request_id).await?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;

    load_user_local_factors_response(pool, scope.environment, user_id, request_id).await
}

async fn revoke_all_user_local_factors(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentUserPath>,
    Json(req): Json<RevokeAllEndUserFactorsRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_human_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match revoke_all_factors_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(resp) => resp,
    }
}

async fn revoke_all_factors_inner(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentUserPath,
    session: &super::state::ManagementSession,
    req: &RevokeAllEndUserFactorsRequest,
    request_id: &str,
) -> Result<UserLocalFactorsResponse, Response> {
    let reason = validate_reason(&req.reason, request_id)?;
    let user_id = require_user_id_param(params, request_id)?;
    let scope = require_environment_lifecycle_scope(
        pool,
        params,
        session,
        request_id,
        "Insufficient permissions to revoke end-user factors",
    )
    .await?;
    let now = current_epoch_i64(request_id)?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions to revoke end-user factors",
    )
    .await?;
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM aegaeon.end_users
         WHERE environment_id = $1 AND id = $2 AND status <> 'DELETED'
         FOR UPDATE",
    )
    .bind(scope.environment)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to lock end-user row"))?;
    if found.is_none() {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "User not found in this Environment",
            None,
            Some(request_id),
        ));
    }

    let changed = retire_account_factors(&mut tx, scope.environment, user_id, now)
        .await
        .map_err(|e| management_database_error(request_id, &e, "Failed to retire user factors"))?;
    sqlx::query(
        "UPDATE aegaeon.end_users
         SET organization_identity_revision = CASE
                 WHEN organization_identity_revision < 9223372036854775807
                 THEN organization_identity_revision + 1
                 ELSE organization_identity_revision
             END,
             organization_reauthentication_after = GREATEST(
                 organization_reauthentication_after,
                 $3,
                 floor(extract(epoch FROM clock_timestamp()))::bigint
             )
         WHERE environment_id = $1 AND id = $2",
    )
    .bind(scope.environment)
    .bind(user_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        management_database_error(
            request_id,
            &e,
            "Failed to advance account identity revision",
        )
    })?;

    write_management_control_plane_audit_event(
        &mut tx,
        ManagementControlPlaneAuditEvent {
            scope,
            administrator_id: session.administrator_id,
            request_id,
            event_type: "management.endUserFactors.revokedAll.v1",
            target_type: "END_USER",
            target_id: user_id.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::FactorsRevoke.id(),
                "factorsRetired": changed,
                "advancedOrganizationIdentityRevision": true,
                "reason": reason,
            }),
        },
    )
    .await?;
    session_support::confirm_current_session(&mut tx, state, headers, session, request_id).await?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;

    load_user_local_factors_response(pool, scope.environment, user_id, request_id).await
}
