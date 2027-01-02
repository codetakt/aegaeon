//! `/api/v1` offline FIDO MDS v3.1, pinned trust-anchor, and offline CRL
//! management + advance expiration observability (`#572` Scope 2).

mod auth;
pub mod replica;
pub(in crate::web::management) mod store;

use axum::{
    extract::{Path, State},
    http::{header::ETAG, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;

use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::management::types::{
    ActivateLocalAuthMdsSnapshotRequest, CreateLocalAuthTrustAnchorRequest,
    ListLocalAuthTrustAnchorsResponse, RetireLocalAuthTrustAnchorRequest,
    UploadLocalAuthCrlRequest, UploadLocalAuthMdsSnapshotRequest,
};

use super::step_up::require_strong_management_step_up;
use super::{
    begin_management_transaction, commit_management_transaction,
    load_locked_environment_mutation_context, management_db_pool, management_internal_error,
    parse_uuid_param, require_environment_lifecycle_scope, require_human_management_session_async,
    require_management_session_async, require_team_lifecycle_role_in_transaction, session_support,
    transactions, AppState, RequestContext, TeamEnvironmentPath,
};
use auth::{
    format_trust_etag, lock_routine_trust_refresh_caller_in_tx, require_exact_if_match,
    require_routine_trust_refresh_scope, require_trust_read_scope, trust_etag_header,
    validate_non_empty_reason,
};
use store::{
    activate_staged_mds_snapshot_in_tx, anchor_to_dto, compute_status_response,
    insert_pinned_trust_anchor_in_tx, load_full_trust_bundle_from_pool,
    load_full_trust_bundle_in_tx, retire_pinned_trust_anchor_in_tx, upload_mds_snapshot_in_tx,
    upload_offline_crl_in_tx, TrustMutationContext,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TeamEnvironmentAnchorPath {
    team_id: String,
    environment_id: String,
    anchor_id: String,
}

impl TeamEnvironmentAnchorPath {
    fn as_env_path(&self) -> TeamEnvironmentPath {
        TeamEnvironmentPath::from_raw(self.team_id.clone(), self.environment_id.clone())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TeamEnvironmentMdsDigestPath {
    team_id: String,
    environment_id: String,
    digest: String,
}

impl TeamEnvironmentMdsDigestPath {
    fn as_env_path(&self) -> TeamEnvironmentPath {
        TeamEnvironmentPath::from_raw(self.team_id.clone(), self.environment_id.clone())
    }
}

pub(super) const MDS_ROUTE: &str =
    "/teams/:teamId/environments/:environmentId/localAuthMdsSnapshots";
pub(super) const CRL_ROUTE: &str = "/teams/:teamId/environments/:environmentId/localAuthCrls";
// Compact JWS plus a bounded JSON envelope. Six 16 KiB intermediates
// and a 4 MiB CRL occupy less than 6 MiB after Base64 encoding.
pub(super) const MDS_LIMIT: usize = 32 * 1024 * 1024 + 64 * 1024;
pub(super) const CRL_LIMIT: usize = 6 * 1024 * 1024;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/teams/:teamId/environments/:environmentId/localAuthTrustStatus",
            get(get_local_auth_trust_status),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/localAuthTrustAnchors",
            get(list_local_auth_trust_anchors).post(create_local_auth_trust_anchor),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/localAuthTrustAnchors/:anchorId/retire",
            post(retire_local_auth_trust_anchor),
        )
        .route(
            MDS_ROUTE,
            post(upload_local_auth_mds_snapshot)
                .layer(axum::extract::DefaultBodyLimit::max(MDS_LIMIT)),
        )
        .route(
            "/teams/:teamId/environments/:environmentId/localAuthMdsSnapshots/:digest/activate",
            post(activate_local_auth_mds_snapshot),
        )
        .route(
            CRL_ROUTE,
            post(upload_local_auth_crl).layer(axum::extract::DefaultBodyLimit::max(CRL_LIMIT)),
        )
}

pub(super) async fn locked_epoch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request_id: &str,
) -> Result<i64, Response> {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| {
            super::http_errors::management_database_error(
                request_id,
                &e,
                "Failed to read database clock",
            )
        })
}

fn check_trust_deadline(now: i64, deadline: i64, request_id: &str) -> Result<(), Response> {
    if now >= deadline {
        return Err(super::error_response(
            StatusCode::CONFLICT,
            "trust_material_expired",
            "Trust material expired before commit",
            None,
            Some(request_id),
        ));
    }
    Ok(())
}

fn current_epoch_i64(request_id: &str) -> Result<i64, Response> {
    let now_u64 = crate::web::now_epoch_secs()
        .map_err(|_| management_internal_error(request_id, "System clock unavailable"))?;
    i64::try_from(now_u64).map_err(|_| management_internal_error(request_id, "Clock overflow"))
}

async fn get_local_auth_trust_status(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    let scope = match require_trust_read_scope(pool, &params, &session, id).await {
        Ok(scope) => scope,
        Err(resp) => return resp,
    };
    let now = match current_epoch_i64(id) {
        Ok(now) => now,
        Err(resp) => return resp,
    };
    let status = match compute_status_response(
        pool,
        scope.environment,
        state.management.step_up.is_active(),
        &state.management.cfg.local_auth_expected_replica_ids,
        now,
        id,
    )
    .await
    {
        Ok(status) => status,
        Err(resp) => return resp,
    };
    let etag = match trust_etag_header(status.revision, &status.trust_fingerprint, id) {
        Ok(etag) => etag,
        Err(resp) => return resp,
    };
    (StatusCode::OK, [(ETAG, etag)], Json(status)).into_response()
}

async fn list_local_auth_trust_anchors(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    let scope = match require_trust_read_scope(pool, &params, &session, id).await {
        Ok(scope) => scope,
        Err(resp) => return resp,
    };
    let bundle = match load_full_trust_bundle_from_pool(pool, scope.environment, id).await {
        Ok(bundle) => bundle,
        Err(resp) => return resp,
    };
    let fp = bundle.trust_fingerprint();
    let etag = match trust_etag_header(bundle.state.revision, &fp, id) {
        Ok(etag) => etag,
        Err(resp) => return resp,
    };
    let body = ListLocalAuthTrustAnchorsResponse {
        trust_anchors: bundle.anchors.iter().map(anchor_to_dto).collect(),
        trust_fingerprint: fp,
    };
    (StatusCode::OK, [(ETAG, etag)], Json(body)).into_response()
}

async fn create_local_auth_trust_anchor(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
    Json(req): Json<CreateLocalAuthTrustAnchorRequest>,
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
    match create_trust_anchor_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok((anchor, rev, fp)) => match trust_etag_header(rev, &fp, id) {
            Ok(etag) => (StatusCode::CREATED, [(ETAG, etag)], Json(anchor)).into_response(),
            Err(resp) => resp,
        },
        Err(resp) => resp,
    }
}

async fn create_trust_anchor_inner(
    state: &AppState,
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentPath,
    session: &super::state::ManagementSession,
    req: &CreateLocalAuthTrustAnchorRequest,
    request_id: &str,
) -> Result<(crate::management::types::LocalAuthTrustAnchor, i64, String), Response> {
    let reason = validate_non_empty_reason(&req.reason, request_id)?;
    let scope = require_environment_lifecycle_scope(
        pool,
        params,
        session,
        request_id,
        "Insufficient permissions for local-auth trust anchor operations",
    )
    .await?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    let step_up = require_strong_management_step_up(
        state,
        headers,
        session,
        LocalAuthManagementAction::TrustAnchorsManage,
        scope.environment,
        request_id,
    )?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions for local-auth trust anchor operations",
    )
    .await?;
    let _ = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;
    let bundle = load_full_trust_bundle_in_tx(&mut tx, scope.environment, true, request_id).await?;
    let now = locked_epoch(&mut tx, request_id).await?;
    require_exact_if_match(
        headers,
        &format_trust_etag(bundle.state.revision, &bundle.trust_fingerprint()),
        request_id,
    )?;

    let out = insert_pinned_trust_anchor_in_tx(
        &mut tx,
        TrustMutationContext {
            scope,
            administrator_id: session.administrator_id,
            reason,
            now_epoch_secs: now,
            request_id,
        },
        step_up.evidence_id,
        req,
    )
    .await?;
    session_support::confirm_current_session(&mut tx, state, headers, session, request_id).await?;
    check_trust_deadline(
        locked_epoch(&mut tx, request_id).await?,
        out.0.not_after_epoch_secs,
        request_id,
    )?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;
    Ok(out)
}

async fn retire_local_auth_trust_anchor(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentAnchorPath>,
    Json(req): Json<RetireLocalAuthTrustAnchorRequest>,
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
    match retire_trust_anchor_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok((anchor, rev, fp)) => match trust_etag_header(rev, &fp, id) {
            Ok(etag) => (StatusCode::OK, [(ETAG, etag)], Json(anchor)).into_response(),
            Err(resp) => resp,
        },
        Err(resp) => resp,
    }
}

async fn retire_trust_anchor_inner(
    state: &AppState,
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentAnchorPath,
    session: &super::state::ManagementSession,
    req: &RetireLocalAuthTrustAnchorRequest,
    request_id: &str,
) -> Result<(crate::management::types::LocalAuthTrustAnchor, i64, String), Response> {
    let reason = validate_non_empty_reason(&req.reason, request_id)?;
    let anchor_id = parse_uuid_param(&params.anchor_id, "anchorId", request_id)?;
    let env_path = params.as_env_path();
    let scope = require_environment_lifecycle_scope(
        pool,
        &env_path,
        session,
        request_id,
        "Insufficient permissions for local-auth trust anchor operations",
    )
    .await?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    let step_up = require_strong_management_step_up(
        state,
        headers,
        session,
        LocalAuthManagementAction::TrustAnchorsManage,
        scope.environment,
        request_id,
    )?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions for local-auth trust anchor operations",
    )
    .await?;
    let _ = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;
    let bundle = load_full_trust_bundle_in_tx(&mut tx, scope.environment, true, request_id).await?;
    let now = locked_epoch(&mut tx, request_id).await?;
    require_exact_if_match(
        headers,
        &format_trust_etag(bundle.state.revision, &bundle.trust_fingerprint()),
        request_id,
    )?;

    let out = retire_pinned_trust_anchor_in_tx(
        &mut tx,
        TrustMutationContext {
            scope,
            administrator_id: session.administrator_id,
            reason,
            now_epoch_secs: now,
            request_id,
        },
        anchor_id,
        req.retire_dependent_crls,
        step_up.evidence_id,
    )
    .await?;
    session_support::confirm_current_session(&mut tx, state, headers, session, request_id).await?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;
    Ok(out)
}

async fn upload_local_auth_mds_snapshot(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
    Json(req): Json<UploadLocalAuthMdsSnapshotRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match upload_mds_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok((status, rev, fp)) => match trust_etag_header(rev, &fp, id) {
            Ok(etag) => (StatusCode::CREATED, [(ETAG, etag)], Json(status)).into_response(),
            Err(resp) => resp,
        },
        Err(resp) => resp,
    }
}

async fn upload_mds_inner(
    state: &AppState,
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentPath,
    session: &super::state::ManagementSession,
    req: &UploadLocalAuthMdsSnapshotRequest,
    request_id: &str,
) -> Result<
    (
        crate::management::types::LocalAuthMdsSnapshotStatus,
        i64,
        String,
    ),
    Response,
> {
    let reason = validate_non_empty_reason(&req.reason, request_id)?;
    let scope = require_routine_trust_refresh_scope(pool, params, session, request_id).await?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    let _ = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;
    let bundle = load_full_trust_bundle_in_tx(&mut tx, scope.environment, true, request_id).await?;
    let now = locked_epoch(&mut tx, request_id).await?;
    require_exact_if_match(
        headers,
        &format_trust_etag(bundle.state.revision, &bundle.trust_fingerprint()),
        request_id,
    )?;

    let out = upload_mds_snapshot_in_tx(
        &mut tx,
        TrustMutationContext {
            scope,
            administrator_id: session.administrator_id,
            reason,
            now_epoch_secs: now,
            request_id,
        },
        &bundle,
        req,
    )
    .await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    check_trust_deadline(
        locked_epoch(&mut tx, request_id).await?,
        out.0.next_update_epoch_secs,
        request_id,
    )?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;
    let _ = compute_status_response(
        pool,
        scope.environment,
        state.management.step_up.is_active(),
        &state.management.cfg.local_auth_expected_replica_ids,
        now,
        request_id,
    )
    .await;
    Ok(out)
}

async fn activate_local_auth_mds_snapshot(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentMdsDigestPath>,
    Json(req): Json<ActivateLocalAuthMdsSnapshotRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match activate_mds_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok((status, rev, fp)) => match trust_etag_header(rev, &fp, id) {
            Ok(etag) => (StatusCode::OK, [(ETAG, etag)], Json(status)).into_response(),
            Err(resp) => resp,
        },
        Err(resp) => resp,
    }
}

async fn activate_mds_inner(
    state: &AppState,
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentMdsDigestPath,
    session: &super::state::ManagementSession,
    req: &ActivateLocalAuthMdsSnapshotRequest,
    request_id: &str,
) -> Result<
    (
        crate::management::types::LocalAuthMdsSnapshotStatus,
        i64,
        String,
    ),
    Response,
> {
    let reason = validate_non_empty_reason(&req.reason, request_id)?;
    let env_path = params.as_env_path();
    let scope = require_routine_trust_refresh_scope(pool, &env_path, session, request_id).await?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    let _ = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;
    let bundle = load_full_trust_bundle_in_tx(&mut tx, scope.environment, true, request_id).await?;
    let now = locked_epoch(&mut tx, request_id).await?;
    require_exact_if_match(
        headers,
        &format_trust_etag(bundle.state.revision, &bundle.trust_fingerprint()),
        request_id,
    )?;

    let out = activate_staged_mds_snapshot_in_tx(
        &mut tx,
        TrustMutationContext {
            scope,
            administrator_id: session.administrator_id,
            reason,
            now_epoch_secs: now,
            request_id,
        },
        &bundle,
        &params.digest,
    )
    .await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    check_trust_deadline(
        locked_epoch(&mut tx, request_id).await?,
        out.0.next_update_epoch_secs,
        request_id,
    )?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;
    let _ = compute_status_response(
        pool,
        scope.environment,
        state.management.step_up.is_active(),
        &state.management.cfg.local_auth_expected_replica_ids,
        now,
        request_id,
    )
    .await;
    Ok(out)
}

async fn upload_local_auth_crl(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
    Json(req): Json<UploadLocalAuthCrlRequest>,
) -> Response {
    let id = ctx.request_id.as_str();
    let pool = match management_db_pool(&state, id) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };
    let session = match require_management_session_async(&state, &headers, id).await {
        Ok(session) => session,
        Err(resp) => return resp,
    };
    match upload_crl_inner(&state, pool, &headers, &params, &session, &req, id).await {
        Ok((status, rev, fp)) => match trust_etag_header(rev, &fp, id) {
            Ok(etag) => (StatusCode::CREATED, [(ETAG, etag)], Json(status)).into_response(),
            Err(resp) => resp,
        },
        Err(resp) => resp,
    }
}

async fn upload_crl_inner(
    state: &AppState,
    pool: &sqlx::PgPool,
    headers: &HeaderMap,
    params: &TeamEnvironmentPath,
    session: &super::state::ManagementSession,
    req: &UploadLocalAuthCrlRequest,
    request_id: &str,
) -> Result<(crate::management::types::LocalAuthCrlStatus, i64, String), Response> {
    let reason = validate_non_empty_reason(&req.reason, request_id)?;
    let scope = require_routine_trust_refresh_scope(pool, params, session, request_id).await?;

    let mut conn = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut conn, request_id).await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    let _ = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;
    let bundle = load_full_trust_bundle_in_tx(&mut tx, scope.environment, true, request_id).await?;
    let now = locked_epoch(&mut tx, request_id).await?;
    require_exact_if_match(
        headers,
        &format_trust_etag(bundle.state.revision, &bundle.trust_fingerprint()),
        request_id,
    )?;

    let out = upload_offline_crl_in_tx(
        &mut tx,
        TrustMutationContext {
            scope,
            administrator_id: session.administrator_id,
            reason,
            now_epoch_secs: now,
            request_id,
        },
        &bundle,
        req,
    )
    .await?;
    lock_routine_trust_refresh_caller_in_tx(&mut tx, state, headers, scope, session, request_id)
        .await?;
    check_trust_deadline(
        locked_epoch(&mut tx, request_id).await?,
        out.0.next_update_epoch_secs,
        request_id,
    )?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, conn, request_id).await?;
    let _ = compute_status_response(
        pool,
        scope.environment,
        state.management.step_up.is_active(),
        &state.management.cfg.local_auth_expected_replica_ids,
        now,
        request_id,
    )
    .await;
    Ok(out)
}
