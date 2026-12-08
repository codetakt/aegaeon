pub(super) mod pins;

use super::http_errors::management_database_error;
use super::{
    begin_management_transaction, commit_management_transaction, error_response,
    load_locked_environment_mutation_context, management_db_pool, management_internal_error,
    require_environment_lifecycle_scope, require_human_management_session_async,
    require_team_lifecycle_role_in_transaction, transactions, AppState, RequestContext,
    TeamEnvironmentPath,
};
use crate::management::types::{StagedBrandAsset, UploadBrandAssetRequest};
use axum::{
    extract::{Path, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(super) fn routes() -> Router<AppState> {
    Router::new().route(
        "/teams/:teamId/environments/:environmentId/brandAssets",
        post(upload),
    )
}

async fn upload(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(params): Path<TeamEnvironmentPath>,
    Json(request): Json<UploadBrandAssetRequest>,
) -> Result<Response, Response> {
    let id = ctx.request_id.as_str();
    if headers.contains_key(AUTHORIZATION) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "An interactive administrator session is required",
            None,
            Some(id),
        ));
    }
    let session = require_human_management_session_async(&state, &headers, id).await?;
    let pool = management_db_pool(&state, id)?;
    let denied = "Insufficient permissions to upload presentation assets";
    let scope = require_environment_lifecycle_scope(pool, &params, &session, id, denied).await?;
    let bytes = tokio::task::spawn_blocking(move || {
        crate::hosted_brand_asset::canonicalize_upload(&request.png)
    })
    .await
    .map_err(|_| management_internal_error(id, "Failed to process the image"))?
    .map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_png",
            "Upload one standard base64-encoded PNG within the size limits",
            None,
            Some(id),
        )
    })?;
    let digest = aegaeon_crypto::hash::sha256_hex(&bytes);
    let mut connection = transactions::connection(pool, id).await?;
    let mut tx = begin_management_transaction(&mut connection, id).await?;
    require_team_lifecycle_role_in_transaction(&mut tx, scope.team, &session, id, denied).await?;
    load_locked_environment_mutation_context(&mut tx, scope.team, scope.environment, id).await?;
    let created = stage(&mut tx, scope.environment, &digest, &bytes, id).await?;
    super::session_support::confirm_current_session(&mut tx, &state, &headers, &session, id)
        .await?;
    let committed = commit_management_transaction(tx, id).await;
    transactions::finish(committed, connection, id).await?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(StagedBrandAsset {
            digest,
            bytes: bytes.len(),
        }),
    )
        .into_response())
}

pub(super) async fn lock_capacity(
    tx: &mut Transaction<'_, Postgres>,
    env: Uuid,
    request: &str,
) -> Result<(), Response> {
    let failure =
        |error| management_database_error(request, &error, "Failed to lock the asset quota");
    sqlx::query("INSERT INTO aegaeon.hosted_brand_asset_capacity(environment_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(env).execute(&mut **tx).await.map_err(failure)?;
    sqlx::query("SELECT environment_id FROM aegaeon.hosted_brand_asset_capacity WHERE environment_id=$1 FOR UPDATE")
        .bind(env).fetch_one(&mut **tx).await.map_err(failure)?;
    Ok(())
}

async fn stage(
    tx: &mut Transaction<'_, Postgres>,
    env: Uuid,
    digest: &str,
    bytes: &[u8],
    request: &str,
) -> Result<bool, Response> {
    lock_capacity(tx, env, request).await?;
    let failure =
        |error| management_database_error(request, &error, "Failed to stage presentation asset");
    let present: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM aegaeon.hosted_brand_assets WHERE environment_id=$1 AND digest=$2)")
        .bind(env).bind(digest).fetch_one(&mut **tx).await.map_err(failure)?;
    if present {
        return Ok(false);
    }
    let size = i64::try_from(bytes.len())
        .map_err(|_| management_internal_error(request, "Invalid image size"))?;
    let room: bool = sqlx::query_scalar(
        "SELECT count(*) < 64 AND coalesce(sum(octet_length(png)),0) + $2 <= 8388608
         FROM aegaeon.hosted_brand_assets WHERE environment_id=$1",
    )
    .bind(env)
    .bind(size)
    .fetch_one(&mut **tx)
    .await
    .map_err(failure)?;
    if !room {
        return Err(error_response(
            StatusCode::CONFLICT,
            "asset_quota_exceeded",
            "The Environment is at its presentation asset limit",
            None,
            Some(request),
        ));
    }
    sqlx::query(
        "INSERT INTO aegaeon.hosted_brand_assets(environment_id,digest,png) VALUES ($1,$2,$3)",
    )
    .bind(env)
    .bind(digest)
    .bind(bytes)
    .execute(&mut **tx)
    .await
    .map_err(failure)?;
    Ok(true)
}
