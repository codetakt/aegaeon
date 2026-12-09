use super::{lock_capacity, management_database_error};
use crate::web::{management::error_response, BrandAssets};
use axum::{http::StatusCode, response::Response};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

fn invalid(request: &str) -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "invalid_asset_reference",
        "Each presentation image must be staged in this Environment",
        None,
        Some(request),
    )
}

pub(in crate::web::management) async fn require_staged(
    tx: &mut Transaction<'_, Postgres>,
    env: Uuid,
    document: &Value,
    request: &str,
) -> Result<Vec<String>, Response> {
    let Some(value) = document.pointer("/presentation/assets") else {
        return Ok(Vec::new());
    };
    let refs: Option<BrandAssets> =
        serde_json::from_value(value.clone()).map_err(|_| invalid(request))?;
    let hashes = refs.map(|r| r.digests()).unwrap_or_default();
    if !hashes.is_empty() {
        lock_capacity(tx, env, request).await?;
        let all: bool = sqlx::query_scalar(
            "SELECT count(*)=cardinality($2::text[]) FROM aegaeon.hosted_brand_assets
             WHERE environment_id=$1 AND digest=ANY($2)",
        )
        .bind(env)
        .bind(&hashes)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| management_database_error(request, &e, "Failed to verify staged images"))?;
        if !all {
            return Err(invalid(request));
        }
    }
    Ok(hashes)
}

pub(in crate::web::management) async fn publish(
    tx: &mut Transaction<'_, Postgres>,
    env: Uuid,
    version: Uuid,
    request: &str,
) -> Result<(), Response> {
    let error = |e| management_database_error(request, &e, "Failed to publish presentation assets");
    let document: Value = sqlx::query_scalar("SELECT configuration_document FROM aegaeon.configuration_versions WHERE environment_id=$1 AND id=$2")
       .bind(env).bind(version).fetch_one(&mut **tx).await.map_err(error)?;
    let hashes = require_staged(tx, env, &document, request).await?;
    if hashes.is_empty() {
        let has_pins: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM aegaeon.hosted_brand_web_pins WHERE environment_id=$1 AND (active OR rollback))")
            .bind(env).fetch_one(&mut **tx).await.map_err(error)?;
        if !has_pins {
            return Ok(());
        }
        lock_capacity(tx, env, request).await?;
    }
    // Active and rollback move in the same transaction as the configuration.
    // Retired references remain pinned until the old rendering fleet drains.
    sqlx::query(
        "UPDATE aegaeon.hosted_brand_web_pins SET rollback=active,active=false
                 WHERE environment_id=$1 AND (active OR rollback)",
    )
    .bind(env)
    .execute(&mut **tx)
    .await
    .map_err(error)?;
    sqlx::query("INSERT INTO aegaeon.hosted_brand_web_pins(environment_id,digest,active,render_until)
                 SELECT $1,hash,true,'infinity'::timestamptz FROM unnest($2::text[]) AS digest(hash)
                 ON CONFLICT (environment_id,digest) DO UPDATE SET active=true,render_until='infinity'::timestamptz,
                     drained_deployment=NULL,drained_generation=NULL")
        .bind(env).bind(&hashes).execute(&mut **tx).await.map_err(error)?;
    Ok(())
}
