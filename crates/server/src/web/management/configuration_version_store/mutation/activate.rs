use crate::web::management::http_errors::management_database_error as database_error;
use axum::{http::StatusCode, response::Response};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::super::super::{error_response, management_internal_error, required_row_value};

pub(in crate::web::management) async fn switch_active_configuration_version(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    previous_configuration_version_id: Uuid,
    next_configuration_version_id: Uuid,
    request_id: &str,
) -> Result<String, Response> {
    // Derive the source from the locked environment even when a caller has
    // already loaded it. A stale source must never strand concurrent creations.
    let active: Option<Uuid> = sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT active_configuration_version_id FROM aegaeon.environments
         WHERE id = $1 FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| database_error(request_id, &error, "Failed to lock active configuration"))?
    .flatten();
    if active != Some(previous_configuration_version_id) {
        return Err(error_response(
            StatusCode::CONFLICT,
            "base_version_mismatch",
            "The active configuration version changed",
            None,
            Some(request_id),
        ));
    }
    let unresolved: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM aegaeon.clients WHERE environment_id = $1 AND dpop_bound_access_tokens IS NULL)",
    ).bind(environment_id).fetch_one(&mut **tx).await
        .map_err(|error| database_error(request_id, &error, "Failed to check client DPoP requirements"))?;
    if unresolved {
        return Err(management_internal_error(
            request_id,
            "Client DPoP requirements are unresolved",
        ));
    }
    super::membership::carry_configuration_membership(
        tx,
        environment_id,
        previous_configuration_version_id,
        next_configuration_version_id,
        request_id,
    )
    .await?;

    if previous_configuration_version_id != next_configuration_version_id {
        crate::web::management::brand_assets::pins::publish(
            tx,
            environment_id,
            next_configuration_version_id,
            request_id,
        )
        .await?;
        archive_previous_configuration(
            tx,
            environment_id,
            previous_configuration_version_id,
            request_id,
        )
        .await?;
    }

    let result = sqlx::query(
        r"
UPDATE aegaeon.configuration_versions
SET status = 'ACTIVE', activated_at = now()
WHERE id = $1 AND environment_id = $2
  AND status <> 'ARCHIVED'
        ",
    )
    .bind(next_configuration_version_id)
    .bind(environment_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| database_error(request_id, &error, "Failed to activate configuration"))?;
    if result.rows_affected() != 1 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Configuration version is archived or unavailable",
            None,
            Some(request_id),
        ));
    }

    let row = sqlx::query(
        r#"
UPDATE aegaeon.environments
SET active_configuration_version_id = $1, updated_at = now()
WHERE id = $2
RETURNING to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS updated_at
        "#,
    )
    .bind(next_configuration_version_id)
    .bind(environment_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| database_error(request_id, &error, "Failed to update environment"))?;

    required_row_value(
        &row,
        "updated_at",
        request_id,
        "Failed to read updated environment",
    )
}

async fn archive_previous_configuration(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    previous_configuration_version_id: Uuid,
    request_id: &str,
) -> Result<(), Response> {
    sqlx::query(
        r"
UPDATE aegaeon.configuration_versions
SET status = 'ARCHIVED', archived_at = now()
WHERE id = $1
  AND environment_id = $2
  AND status = 'ACTIVE'
        ",
    )
    .bind(previous_configuration_version_id)
    .bind(environment_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        database_error(
            request_id,
            &error,
            "Failed to archive previous configuration",
        )
    })?;
    Ok(())
}
