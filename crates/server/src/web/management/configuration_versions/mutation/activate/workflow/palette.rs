use crate::web::management::configuration_documents::ConfigurationVersionAuditContext;
use crate::web::management::configuration_version_store::configuration_version_from_row_result;
use crate::web::management::configuration_versions::FETCH_CONFIGURATION_VERSION_ROW_SQL;
use crate::web::management::etag_support::representation_etag;
use crate::web::management::state::ManagementSession;
use crate::web::management::{
    error_response, get_management_session_id, management_internal_error,
    ManagementEnvironmentScope,
};
use crate::web::AppState;
use axum::{
    http::{header::IF_MATCH, HeaderMap, StatusCode},
    response::Response,
};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(super) struct Acceptance {
    pub(super) fingerprint: String,
    diagnostics: Value,
    reason: String,
}

pub(super) async fn require_preview(
    tx: &mut Transaction<'_, Postgres>,
    scope: ManagementEnvironmentScope,
    version_id: Uuid,
    headers: &HeaderMap,
    reason: &str,
    request_id: &str,
) -> Result<Acceptance, Response> {
    let mut tags = headers.get_all(IF_MATCH).iter();
    let tag = tags.next().ok_or_else(|| {
        error_response(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match must identify the reviewed configuration version",
            None,
            Some(request_id),
        )
    })?;
    // Both the Environment and version are locked by the activation workflow.
    // Compare the same representation returned by GET, including the active base.
    let row = sqlx::query(FETCH_CONFIGURATION_VERSION_ROW_SQL)
        .bind(version_id)
        .bind(scope.environment)
        .bind(scope.team)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| {
            crate::web::management::http_errors::management_database_error(
                request_id,
                &error,
                "Failed to load palette preview",
            )
        })?;
    let version = configuration_version_from_row_result(&row, request_id)?;
    if tags.next().is_some() || *tag != representation_etag(&version)? {
        return Err(error_response(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "The palette preview has changed",
            None,
            Some(request_id),
        ));
    }
    if reason.len() > 1024 || !crate::util::is_visible_nfc_text(reason) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Provide a visible reason of at most 1024 UTF-8 bytes",
            None,
            Some(request_id),
        ));
    }
    let preview = version.palette_review.ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The palette has no warnings to acknowledge",
            None,
            Some(request_id),
        )
    })?;
    let fingerprint = preview["fingerprint"]
        .as_str()
        .ok_or_else(|| management_internal_error(request_id, "Invalid palette preview"))?;
    Ok(Acceptance {
        fingerprint: fingerprint.to_owned(),
        diagnostics: preview["diagnostics"].clone(),
        reason: reason.to_owned(),
    })
}

pub(super) async fn record_acceptance(
    tx: &mut Transaction<'_, Postgres>,
    context: &ConfigurationVersionAuditContext<'_>,
    review: Acceptance,
    request_id: &str,
) -> Result<(), Response> {
    let version = context.transition.to_configuration_version_id;
    let environment = context.scope.environment;
    let receipt = serde_json::json!({
        "configurationVersionId": version, "environmentId": environment,
        "fingerprint": review.fingerprint, "diagnostics": review.diagnostics,
        "reason": review.reason, "actorId": context.administrator_id
    });
    sqlx::query("UPDATE aegaeon.configuration_versions SET palette_acknowledgment = $3::jsonb || jsonb_build_object('acceptedAt', clock_timestamp()) WHERE id = $1 AND environment_id = $2 RETURNING id")
        .bind(version).bind(environment).bind(receipt)
        .fetch_one(&mut **tx).await
        .map_err(|error| crate::web::management::http_errors::management_database_error(
            request_id, &error, "Failed to record the palette acknowledgment"))?;
    Ok(())
}

pub(super) async fn confirm_current_session(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    headers: &HeaderMap,
    original: &ManagementSession,
    request_id: &str,
) -> Result<(), Response> {
    let expired = || {
        error_response(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Interactive management session expired",
            None,
            Some(request_id),
        )
    };
    let sid = get_management_session_id(headers, request_id)?.ok_or_else(expired)?;
    let now = crate::web::now_epoch_secs()
        .map_err(|_| management_internal_error(request_id, "Clock unavailable"))?;
    let live = state
        .management
        .sessions
        .check_for_commit(tx, &sid, now, request_id)
        .await
        .map_err(|error| {
            crate::web::management::http_errors::management_session_error(request_id, &error)
        })?;
    if live.is_some_and(|session| {
        session.is_human_session() && session.administrator_id == original.administrator_id
    }) {
        Ok(())
    } else {
        Err(expired())
    }
}
