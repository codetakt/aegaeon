use crate::web::management::transactions;
mod loading;
mod palette;
mod persist;

use super::super::super::super::configuration_documents::{
    ConfigurationVersionAuditContext, ConfigurationVersionTransition,
};
use super::super::super::super::policy_patch::{
    require_security_downgrade_authorization, SecurityDowngradeAuthorization,
};
use super::super::super::super::{
    begin_management_transaction, commit_management_transaction, environment_from_locked_context,
    require_environment_lifecycle_scope, require_team_lifecycle_role_in_transaction,
};
use super::super::super::audit::write_configuration_activation_audits;
use crate::management::types::{ActivateConfigurationVersionRequest, EnvironmentMutationResponse};
use crate::web::management::state::ManagementSession;
use axum::response::Response;
use sqlx::PgPool;

pub(super) async fn activate_configuration_version_inner(
    pool: &PgPool,
    params: &crate::web::management::TeamEnvironmentConfigurationVersionPath,
    request: &ActivateConfigurationVersionRequest,
    session: &ManagementSession,
    request_id: &str,
    state: &crate::web::AppState,
    headers: &axum::http::HeaderMap,
) -> Result<EnvironmentMutationResponse, Response> {
    let scope = require_environment_lifecycle_scope(
        pool,
        params,
        session,
        request_id,
        "Insufficient permissions for configuration version operations",
    )
    .await?;
    let configuration_version_id = params.configuration_version_id(request_id)?;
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
    let loading::ActivationLoadedContext {
        environment,
        previous_policy,
        previous_audit_snapshot,
        activated_configuration,
        palette_review,
    } = loading::load_activation_context(
        &mut tx,
        scope.team,
        scope.environment,
        configuration_version_id,
        request_id,
        request
            .palette_acknowledgment_reason
            .as_deref()
            .map(|reason| (headers, reason)),
    )
    .await?;
    let (downgraded_fields, local_auth_outcome) = enforce_activation_policies_in_tx(
        &mut tx,
        (state, headers, session),
        &environment,
        (&previous_policy, &activated_configuration.state.policy),
        request,
        request_id,
    )
    .await?;
    let updated_at = persist::persist_activation_state(
        &mut tx,
        &environment,
        configuration_version_id,
        &activated_configuration,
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
    write_configuration_activation_audits(
        &mut tx,
        &audit_context,
        request,
        &downgraded_fields,
        &previous_audit_snapshot,
        &activated_configuration.audit_snapshot,
    )
    .await?;
    maybe_write_local_auth_activation_audit(
        &mut tx,
        &audit_context,
        configuration_version_id,
        (&previous_policy, &activated_configuration.state.policy),
        &local_auth_outcome,
    )
    .await?;
    record_review_and_confirm_session(
        &mut tx,
        &audit_context,
        palette_review,
        state,
        headers,
        session,
    )
    .await?;
    let commit = commit_management_transaction(tx, request_id).await;
    transactions::finish(commit, management_connection, request_id).await?;

    Ok(EnvironmentMutationResponse {
        environment: environment_from_locked_context(
            &environment,
            configuration_version_id,
            updated_at,
        ),
    })
}

async fn record_review_and_confirm_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit_context: &ConfigurationVersionAuditContext<'_>,
    palette_review: Option<palette::Acceptance>,
    state: &crate::web::AppState,
    headers: &axum::http::HeaderMap,
    session: &ManagementSession,
) -> Result<(), Response> {
    if let Some(review) = palette_review {
        palette::record_acceptance(tx, audit_context, review, audit_context.request_id).await?;
    }
    if session.is_human_session() {
        crate::web::management::session_support::confirm_current_session(
            tx,
            state,
            headers,
            session,
            audit_context.request_id,
        )
        .await?;
    }
    Ok(())
}

async fn enforce_activation_policies_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    caller: (
        &crate::web::AppState,
        &axum::http::HeaderMap,
        &ManagementSession,
    ),
    environment: &crate::web::management::configuration_documents::LockedEnvironmentMutationContext,
    policies: (
        &crate::management::types::PolicyDocument,
        &crate::management::types::PolicyDocument,
    ),
    request: &ActivateConfigurationVersionRequest,
    request_id: &str,
) -> Result<
    (
        Vec<&'static str>,
        crate::web::management::step_up::LocalAuthPolicyActivationOutcome,
    ),
    Response,
> {
    let outcome = crate::web::management::step_up::enforce_local_auth_policy_activation_gates(
        caller.0,
        caller.1,
        caller.2,
        environment.scope.environment,
        &environment.issuer_host,
        &environment.issuer_url,
        policies.0,
        policies.1,
        request_id,
    )?;
    let downgraded_fields = require_security_downgrade_authorization(
        policies.0,
        policies.1,
        SecurityDowngradeAuthorization {
            allowed: request.allow_security_downgrade == Some(true),
            reason: request.reason.as_deref(),
        },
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
        policies.1,
        now_epoch_secs,
        request_id,
    )
    .await?;
    Ok((downgraded_fields, outcome))
}

async fn maybe_write_local_auth_activation_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit_context: &ConfigurationVersionAuditContext<'_>,
    configuration_version_id: uuid::Uuid,
    policies: (
        &crate::management::types::PolicyDocument,
        &crate::management::types::PolicyDocument,
    ),
    outcome: &crate::web::management::step_up::LocalAuthPolicyActivationOutcome,
) -> Result<(), Response> {
    if policies.0.local_authentication == policies.1.local_authentication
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
            event_type: "management.localAuthPolicy.activated.v1",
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
