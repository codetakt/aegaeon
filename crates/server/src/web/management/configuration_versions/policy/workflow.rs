use super::super::super::configuration_documents::{
    build_policy_patch_configuration, ConfigurationVersionAuditContext,
    ConfigurationVersionTransition,
};
use super::super::super::{
    begin_management_transaction, commit_management_transaction, environment_from_locked_context,
    parse_uuid_param, require_environment_lifecycle_scope,
    require_team_lifecycle_role_in_transaction,
    runtime_activation_status_for_management_database_write,
};
use super::super::audit::write_policy_patch_audit;
use super::super::policy_patch::{
    create_policy_patch_configuration_version, load_policy_patch_base_context,
};
use crate::management::types::{PolicyPatchRequest, PolicyPatchResponse};
use crate::web::management::state::ManagementSession;
use crate::web::management::transactions;
use axum::response::Response;
use sqlx::PgPool;

pub(super) async fn patch_policies_inner(
    state: &crate::web::AppState,
    headers: &axum::http::HeaderMap,
    pool: &PgPool,
    params: &crate::web::management::TeamEnvironmentPath,
    session: &ManagementSession,
    req: &PolicyPatchRequest,
    request_id: &str,
) -> Result<PolicyPatchResponse, Response> {
    let scope = require_environment_lifecycle_scope(
        pool,
        params,
        session,
        request_id,
        "Insufficient permissions for policy operations",
    )
    .await?;
    let base_configuration_version_id = parse_uuid_param(
        &req.base_configuration_version_id,
        "baseConfigurationVersionId",
        request_id,
    )?;

    let mut management_connection = transactions::connection(pool, request_id).await?;
    let mut tx = begin_management_transaction(&mut management_connection, request_id).await?;
    require_team_lifecycle_role_in_transaction(
        &mut tx,
        scope.team,
        session,
        request_id,
        "Insufficient permissions for policy operations",
    )
    .await?;
    let (environment, current_document) =
        load_policy_patch_base_context(&mut tx, scope, base_configuration_version_id, request_id)
            .await?;
    let previous_policy =
        crate::web::management::configuration_documents::load_policy_from_configuration_snapshot(
            &current_document,
            request_id,
        )?;
    let local_auth_outcome = enforce_and_verify_local_auth_on_patch(
        &mut tx,
        state,
        headers,
        session,
        &environment,
        (&previous_policy, req),
        request_id,
    )
    .await?;
    let draft = build_policy_patch_configuration(current_document, &environment, req, request_id)?;
    crate::web::management::target_scope_boundary::validate_policy_scopes(
        &mut tx,
        environment.scope.environment,
        environment.active_configuration_version_id,
        &draft.configuration.state.policy,
        request_id,
    )
    .await?;
    let (configuration_version_id, updated_at) = create_policy_patch_configuration_version(
        &mut tx,
        &environment,
        session.administrator_id,
        req,
        &draft,
        request_id,
    )
    .await?;

    let audit_context = ConfigurationVersionAuditContext {
        scope: environment.scope,
        administrator_id: session.administrator_id,
        request_id,
        transition: ConfigurationVersionTransition {
            from_configuration_version_id: environment.active_configuration_version_id,
            to_configuration_version_id: configuration_version_id,
        },
    };
    write_policy_patch_audit(&mut tx, &audit_context, req, &draft.downgraded_fields).await?;
    maybe_write_local_auth_patch_audit(
        &mut tx,
        &audit_context,
        configuration_version_id,
        &previous_policy,
        &draft.configuration.state.policy,
        &local_auth_outcome,
    )
    .await?;
    if session.is_human_session() {
        crate::web::management::session_support::confirm_current_session(
            &mut tx, state, headers, session, request_id,
        )
        .await?;
    }
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, management_connection, request_id).await?;

    Ok(PolicyPatchResponse {
        policy: draft.configuration.state.policy.clone(),
        environment: environment_from_locked_context(
            &environment,
            configuration_version_id,
            updated_at,
        ),
        runtime_activation: runtime_activation_status_for_management_database_write(),
    })
}

async fn enforce_and_verify_local_auth_on_patch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &crate::web::AppState,
    headers: &axum::http::HeaderMap,
    session: &ManagementSession,
    environment: &crate::web::management::configuration_documents::LockedEnvironmentMutationContext,
    patch_input: (
        &crate::management::types::PolicyDocument,
        &PolicyPatchRequest,
    ),
    request_id: &str,
) -> Result<crate::web::management::step_up::LocalAuthPolicyActivationOutcome, Response> {
    let candidate = crate::web::management::policy_patch::apply_policy_patch(
        patch_input.0.clone(),
        patch_input.1,
    );
    crate::web::management::configuration_documents::validate_patched_policy(
        &candidate, request_id,
    )?;
    let outcome = crate::web::management::step_up::enforce_local_auth_policy_activation_gates(
        state,
        headers,
        session,
        environment.scope.environment,
        &environment.issuer_host,
        &environment.issuer_url,
        patch_input.0,
        &candidate,
        request_id,
    )?;
    let now_epoch_secs = crate::web::now_epoch_secs()
        .ok()
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(|| {
            crate::web::management::management_internal_error(request_id, "Clock unavailable")
        })?;
    crate::web::management::local_auth_trust::store::ensure_hardware_policy_trust_ready_in_tx(
        tx,
        environment.scope.environment,
        &candidate,
        now_epoch_secs,
        request_id,
    )
    .await?;
    Ok(outcome)
}

async fn maybe_write_local_auth_patch_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit_context: &ConfigurationVersionAuditContext<'_>,
    configuration_version_id: uuid::Uuid,
    previous_policy: &crate::management::types::PolicyDocument,
    next_policy: &crate::management::types::PolicyDocument,
    outcome: &crate::web::management::step_up::LocalAuthPolicyActivationOutcome,
) -> Result<(), Response> {
    if previous_policy.local_authentication == next_policy.local_authentication
        && outcome.step_up_evidence_id.is_none()
        && !outcome.acknowledged_no_recovery_path
    {
        return Ok(());
    }
    crate::web::management::write_management_control_plane_audit_event(
        tx,
        crate::web::management::ManagementControlPlaneAuditEvent {
            scope: audit_context.scope,
            administrator_id: audit_context.administrator_id,
            request_id: audit_context.request_id,
            event_type: "management.localAuthPolicy.patched.v1",
            target_type: "CONFIGURATION_VERSION",
            target_id: configuration_version_id.to_string(),
            data: serde_json::json!({
                "managementActionId": outcome.action.id(),
                "stepUpEvidenceId": outcome.step_up_evidence_id.map(|id| id.to_string()),
                "acknowledgedNoRecoveryPath": outcome.acknowledged_no_recovery_path,
                "obsoleteNoRecoveryAcknowledgmentWarning": outcome.obsolete_no_recovery_acknowledgment_warning,
            }),
        },
    )
    .await
}
