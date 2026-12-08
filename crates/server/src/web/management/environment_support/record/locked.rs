use crate::web::management::http_errors::management_database_error as database_error;
use axum::response::Response;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::super::super::{management_environment_not_found, management_internal_error};
use super::super::rows::environment_row_from_pg_row;
use super::super::types::ManagementEnvironmentRecord;
use super::mapper::management_environment_record_from_row;

pub(in crate::web::management) async fn load_management_environment_record_for_update(
    tx: &mut Transaction<'_, Postgres>,
    team_id: Uuid,
    environment_id: Uuid,
    request_id: &str,
) -> Result<ManagementEnvironmentRecord, Response> {
    load_environment_in_transaction(tx, team_id, environment_id, request_id, true).await
}

pub(in crate::web::management) async fn load_environment_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    team_id: Uuid,
    environment_id: Uuid,
    request_id: &str,
    for_update: bool,
) -> Result<ManagementEnvironmentRecord, Response> {
    let read = super::super::rows::LOAD_ENVIRONMENT_ROW_SQL;
    let locked;
    let query = if for_update {
        locked = format!("{read} FOR UPDATE OF e");
        &locked
    } else {
        read
    };
    let row = sqlx::query(query)
        .bind(environment_id)
        .bind(team_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| database_error(request_id, &error, "Database query failed"))?
        .map(|row| environment_row_from_pg_row(&row))
        .transpose()
        .map_err(|_| management_internal_error(request_id, "Failed to read environment"))?;

    let Some(row) = row else {
        return Err(management_environment_not_found(request_id));
    };

    management_environment_record_from_row(team_id, environment_id, row, request_id)
}
