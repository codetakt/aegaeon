use super::super::super::super::configuration_documents::{
    prepare_configuration_document, require_configuration_owner,
    validate_configuration_version_document, validate_palette_preview_draft,
    LockedEnvironmentMutationContext,
};
use super::super::super::super::configuration_version_store::{
    configuration_version_from_row_result, insert_configuration_version_row,
    load_next_configuration_version_number,
};
use super::super::super::super::{
    begin_management_transaction, commit_management_transaction, error_response,
    load_locked_environment_mutation_context, management_internal_error, parse_uuid_param,
    require_environment_lifecycle_scope, require_team_lifecycle_role_in_transaction,
};
use crate::management::types::{ConfigurationVersion, CreateConfigurationVersionRequest};
use crate::web::management::state::ManagementSession;
use crate::web::management::transactions;
use axum::{http::StatusCode, response::Response};
use sqlx::PgPool;

pub(super) async fn create_configuration_version_inner(
    state: &crate::web::AppState,
    pool: &PgPool,
    params: &crate::web::management::TeamEnvironmentPath,
    session: &ManagementSession,
    req: &CreateConfigurationVersionRequest,
    request_id: &str,
) -> Result<ConfigurationVersion, Response> {
    let base_configuration_version_id = parse_uuid_param(
        &req.base_configuration_version_id,
        "baseConfigurationVersionId",
        request_id,
    )?;
    let scope = require_environment_lifecycle_scope(
        pool,
        params,
        session,
        request_id,
        "Insufficient permissions for configuration version operations",
    )
    .await?;
    let mut management_connection = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut management_connection, request_id).await?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions for configuration version operations",
    )
    .await?;
    let environment_context = load_locked_environment_mutation_context(
        &mut tx,
        scope.team,
        scope.environment,
        request_id,
    )
    .await?;

    if environment_context.active_configuration_version_id != base_configuration_version_id {
        return Err(error_response(
            StatusCode::CONFLICT,
            "base_version_mismatch",
            "baseConfigurationVersionId did not match the active configuration version",
            None,
            Some(request_id),
        ));
    }
    require_configuration_owner(&req.configuration_document, scope.environment, request_id)?;
    validate_draft(req, &environment_context, request_id)?;
    validate_draft_policy_and_pins(&mut tx, state, &environment_context, req, request_id).await?;
    let prepared_document =
        prepare_configuration_document(&req.configuration_document, request_id)?;

    let next_version_number = load_next_configuration_version_number(
        &mut tx,
        environment_context.scope.environment,
        request_id,
    )
    .await?;
    let row = insert_configuration_version_row(
        &mut tx,
        environment_context.scope.environment,
        next_version_number,
        base_configuration_version_id,
        session.administrator_id,
        req.comment.as_deref(),
        &prepared_document,
    )
    .await
    .map_err(|_| {
        error_response(
            StatusCode::CONFLICT,
            "conflict",
            "Failed to create configuration version",
            None,
            Some(request_id),
        )
    })?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, management_connection, request_id).await?;

    configuration_version_from_row_result(&row, request_id).map_err(|_| {
        management_internal_error(request_id, "Failed to read created configuration version")
    })
}

async fn validate_draft_policy_and_pins(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &crate::web::AppState,
    environment_context: &LockedEnvironmentMutationContext,
    req: &CreateConfigurationVersionRequest,
    request_id: &str,
) -> Result<(), Response> {
    let policy =
        crate::web::management::configuration_documents::require_configuration_policy_for_request(
            &req.configuration_document,
            request_id,
        )?;
    if policy.local_authentication.is_some() || state.management.cfg.management_rp_id.is_some() {
        crate::runtime_configuration::validate_end_user_rp_host_and_origin(
            &environment_context.issuer_host,
            &environment_context.issuer_url,
            state.management.cfg.management_rp_id.as_deref(),
        )
        .map_err(|msg| {
            error_response(
                StatusCode::BAD_REQUEST,
                "rp_boundary_conflict",
                msg,
                None,
                Some(request_id),
            )
        })?;
    }
    crate::web::management::target_scope_boundary::validate_policy_scopes(
        tx,
        environment_context.scope.environment,
        environment_context.active_configuration_version_id,
        &policy,
        request_id,
    )
    .await?;
    crate::web::management::brand_assets::pins::require_staged(
        tx,
        environment_context.scope.environment,
        &req.configuration_document,
        request_id,
    )
    .await?;
    Ok(())
}

fn validate_draft(
    req: &CreateConfigurationVersionRequest,
    context: &LockedEnvironmentMutationContext,
    request_id: &str,
) -> Result<(), Response> {
    let validate = if req.preview_palette_warnings {
        validate_palette_preview_draft
    } else {
        validate_configuration_version_document
    };
    validate(
        &req.configuration_document,
        &context.issuer_host,
        &context.issuer_url,
        request_id,
    )
}
