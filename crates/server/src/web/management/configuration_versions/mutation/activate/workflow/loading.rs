use axum::response::Response;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::management::types::PolicyDocument;
use crate::web::management::configuration_documents::{
    load_policy_from_configuration_snapshot, parse_reviewed_environment_configuration,
    require_configuration_owner, ActivatedEnvironmentConfiguration,
    LockedEnvironmentMutationContext,
};
use crate::web::management::configuration_federation::{
    federation_configuration_audit_snapshot, FederationConfigurationAuditSnapshot,
};
use crate::web::management::configuration_version_store::{
    load_configuration_document_for_update, load_configuration_document_required,
};
use crate::web::management::load_locked_environment_mutation_context;

pub(super) struct ActivationLoadedContext {
    pub(super) environment: LockedEnvironmentMutationContext,
    pub(super) previous_policy: PolicyDocument,
    pub(super) previous_audit_snapshot: FederationConfigurationAuditSnapshot,
    pub(super) palette_review: Option<super::palette::Acceptance>,
    pub(super) activated_configuration: ActivatedEnvironmentConfiguration,
}

pub(super) async fn load_activation_context(
    tx: &mut Transaction<'_, Postgres>,
    team_id: Uuid,
    environment_id: Uuid,
    configuration_version_id: Uuid,
    request_id: &str,
    acknowledgment: Option<(&axum::http::HeaderMap, &str)>,
) -> Result<ActivationLoadedContext, Response> {
    let environment =
        load_locked_environment_mutation_context(tx, team_id, environment_id, request_id).await?;
    let previous_configuration_document = load_configuration_document_required(
        tx,
        environment.scope.environment,
        environment.active_configuration_version_id,
        request_id,
    )
    .await?;
    let previous_policy =
        load_policy_from_configuration_snapshot(&previous_configuration_document, request_id)?;
    let previous_audit_snapshot =
        federation_configuration_audit_snapshot(&previous_configuration_document);
    let configuration_document = load_configuration_document_for_update(
        tx,
        environment.scope.environment,
        configuration_version_id,
        request_id,
    )
    .await?;
    require_configuration_owner(&configuration_document, environment_id, request_id)?;
    let palette_review = if let Some((headers, reason)) = acknowledgment {
        Some(
            super::palette::require_preview(
                &mut *tx,
                environment.scope,
                configuration_version_id,
                headers,
                reason,
                request_id,
            )
            .await?,
        )
    } else {
        None
    };
    let activated_configuration = parse_reviewed_environment_configuration(
        configuration_document,
        &environment.issuer_host,
        &environment.issuer_url,
        request_id,
        palette_review
            .as_ref()
            .map(|review| review.fingerprint.as_str()),
    )?;

    crate::web::management::target_scope_boundary::validate_policy_scopes(
        tx,
        environment.scope.environment,
        environment.active_configuration_version_id,
        &activated_configuration.state.policy,
        request_id,
    )
    .await?;

    Ok(ActivationLoadedContext {
        environment,
        previous_policy,
        previous_audit_snapshot,
        activated_configuration,
        palette_review,
    })
}
