use super::super::session::AuthorizeSessionState;
use crate::web::AppState;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

fn no_cache_json_error(status: StatusCode, error: &str, description: Option<&str>) -> Response {
    let mut response = (
        status,
        Json(crate::oauth_error::json_body(error, description)),
    )
        .into_response();
    crate::util::apply_no_cache_headers(&mut response);
    response
}

pub(super) fn unavailable() -> Response {
    tracing::error!(
        reason = "consent_storage_unavailable",
        "consent request could not be processed"
    );
    no_cache_json_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("consent storage is unavailable"),
    )
}

pub(super) fn invalid() -> Response {
    rejected("consent_request_invalid")
}

pub(super) fn rejected(reason: &'static str) -> Response {
    tracing::warn!(reason, "consent request rejected");
    no_cache_json_error(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        Some("consent request could not be validated; restart authorization"),
    )
}

fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(value.as_bytes()))
}

pub(super) struct Pending {
    pub(super) id: Uuid,
    pub(super) uri: String,
    pub(super) snapshot: Value,
    pub(super) token_digest: String,
}

fn form_token() -> Result<String, Response> {
    let mut entropy = [0u8; 32];
    aegaeon_crypto::rand::fill_random(&mut entropy).map_err(|_| unavailable())?;
    Ok(URL_SAFE_NO_PAD.encode(entropy))
}

pub(super) async fn create(
    state: &AppState,
    session: &AuthorizeSessionState,
    uri: &str,
    snapshot: &Value,
) -> Result<String, Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable())?;
    let sid = session.session_id.as_deref().ok_or_else(invalid)?;
    let token = form_token()?;
    let mut tx = crate::web::authorization_transactions::begin_on_connection_with_limits(
        &mut connection,
        state.environment_id,
        crate::web::authorization_transactions::Kind::Consent,
        uri,
        snapshot,
        &state.cfg.database.authorization_admission,
    )
    .await?;
    sqlx::query("INSERT INTO aegaeon.authorization_consents
        (environment_id,issuer,subject,session_sha256,token_sha256,authorize_uri,request_snapshot,created_at,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,statement_timestamp(),statement_timestamp()+interval '5 minutes')")
        .bind(state.environment_id).bind(state.issuer.as_str()).bind(&session.user_id)
        .bind(digest(sid)).bind(digest(&token)).bind(uri).bind(snapshot)
        .execute(&mut *tx).await.map_err(|_| unavailable())?;
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable())?;
    tx.commit().await.map_err(|_| unavailable())?;
    connection.release().await;
    Ok(token)
}

pub(super) async fn load(
    state: &AppState,
    sid: &str,
    subject: &str,
    token: &str,
) -> Result<Pending, Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable())?;
    let token_digest = digest(token);
    let row = sqlx::query(
        "SELECT id,authorize_uri,request_snapshot FROM aegaeon.authorization_consents
        WHERE environment_id=$1 AND issuer=$2 AND subject=$3 AND session_sha256=$4
        AND token_sha256=$5 AND decision IS NULL AND expires_at > now()",
    )
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(subject)
    .bind(digest(sid))
    .bind(&token_digest)
    .fetch_optional(connection.as_mut().map_err(|_| unavailable())?)
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(|| rejected("consent_transaction_binding_or_lifetime"))?;
    connection.release().await;
    Ok(Pending {
        token_digest,
        id: row.try_get("id").map_err(|_| unavailable())?,
        uri: row.try_get("authorize_uri").map_err(|_| unavailable())?,
        snapshot: row.try_get("request_snapshot").map_err(|_| unavailable())?,
    })
}

pub(super) async fn decide(
    state: &AppState,
    session: &AuthorizeSessionState,
    pending: &Pending,
    decision: &str,
) -> Result<(), Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable())?;
    decide_on(
        connection.as_mut().map_err(|_| unavailable())?,
        state,
        session,
        pending,
        decision,
    )
    .await?;
    connection.release().await;
    Ok(())
}

pub(super) async fn decide_on(
    connection: &mut sqlx::PgConnection,
    state: &AppState,
    session: &AuthorizeSessionState,
    pending: &Pending,
    decision: &str,
) -> Result<(), Response> {
    let sid = session.session_id.as_deref().ok_or_else(invalid)?;
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable())?;
    let count = sqlx::query(
        "UPDATE aegaeon.authorization_consents SET decision=$1,decided_at=now()
        WHERE id=$2 AND environment_id=$3 AND issuer=$4 AND subject=$5 AND session_sha256=$6
        AND request_snapshot=$7 AND token_sha256=$8 AND decision IS NULL AND expires_at > statement_timestamp()",
    )
    .bind(decision)
    .bind(pending.id)
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(&session.user_id)
    .bind(digest(sid))
    .bind(&pending.snapshot)
    .bind(&pending.token_digest)
    .execute(connection)
    .await
    .map_err(|_| unavailable())?
    .rows_affected();
    if count != 1 {
        return Err(rejected("consent_changed_before_decision"));
    }
    Ok(())
}

/// Replace the pending form in place, retaining its original binding and expiry.
pub(super) async fn redisplay_on(
    connection: &mut sqlx::PgConnection,
    state: &AppState,
    session: &AuthorizeSessionState,
    pending: &Pending,
    snapshot: &Value,
) -> Result<String, Response> {
    crate::web::authorization_transactions::validate_input(&pending.uri, snapshot)?;
    let sid = session.session_id.as_deref().ok_or_else(invalid)?;
    let token = form_token()?;
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable())?;
    let changed = sqlx::query(
        "UPDATE aegaeon.authorization_consents SET token_sha256=$1, request_snapshot=$2
         WHERE id=$3 AND environment_id=$4 AND issuer=$5 AND subject=$6 AND session_sha256=$7
           AND token_sha256=$8 AND request_snapshot=$9 AND decision IS NULL AND expires_at > statement_timestamp()",
    )
    .bind(digest(&token))
    .bind(snapshot)
    .bind(pending.id)
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(&session.user_id)
    .bind(digest(sid))
    .bind(&pending.token_digest)
    .bind(&pending.snapshot)
    .execute(connection)
    .await
    .map_err(|_| unavailable())?;
    if changed.rows_affected() != 1 {
        return Err(rejected("consent_changed_before_redisplay"));
    }
    Ok(token)
}

#[cfg(test)]
mod closure;
#[cfg(test)]
mod epoch;
