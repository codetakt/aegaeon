//! One outstanding form per session/action, with finite retained Environment
//! capacity across generations. A PostgreSQL transaction serializes allocation.
use super::*;
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use aegaeon_crypto::hash::sha256_digest;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::time::Duration;

pub(super) const COOKIE: &str = "__Host-aegaeon-contact";
const CAPACITY: i64 = 1024;

fn prefix(state: &AppState) -> String {
    crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id)
        .flow_namespace("contact", "form")
}

pub(super) async fn create(
    state: &AppState,
    binding: &BrowserBinding,
    action: Action,
) -> Result<String, ContactError> {
    let mut bytes = [0_u8; 32];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| unavailable())?;
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let digest = sha256_digest(token.as_bytes());
    let prefix = prefix(state);
    let namespace = binding.form_namespace(&prefix, action.label());
    let mut connection = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| unavailable())?;
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tx = connection.begin().await.map_err(|_| unavailable())?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))").bind(&prefix).execute(&mut *tx).await.map_err(|_| unavailable())?;
        let pattern = format!("{prefix}:%");
        // Bounded cleanup; a retained full table refuses new work until enough
        // expired rows can be reclaimed. It never grows on conflict or refusal.
        sqlx::query("DELETE FROM aegaeon.runtime_csrf_tokens WHERE (namespace,token_digest) IN (SELECT namespace,token_digest FROM aegaeon.runtime_csrf_tokens WHERE namespace LIKE $1 AND expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 128 FOR UPDATE)")
            .bind(&pattern).execute(&mut *tx).await.map_err(|_| unavailable())?;
        sqlx::query("DELETE FROM aegaeon.runtime_csrf_tokens WHERE namespace=$1").bind(&namespace).execute(&mut *tx).await.map_err(|_| unavailable())?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM (SELECT 1 FROM aegaeon.runtime_csrf_tokens WHERE namespace LIKE $1 LIMIT 1025) limited")
            .bind(&pattern).fetch_one(&mut *tx).await.map_err(|_| unavailable())?;
        if count>=CAPACITY { return Err(error(StatusCode::TOO_MANY_REQUESTS,LocalMessage::ContactFormCapacity)); }
        sqlx::query("INSERT INTO aegaeon.runtime_csrf_tokens(namespace,token_digest,expires_at) VALUES($1,$2,clock_timestamp()+interval '300 seconds')")
            .bind(&namespace).bind(digest.as_slice()).execute(&mut *tx).await.map_err(|_| unavailable())?;
        crate::organizations::request_work::async_store::admit_current_commit().map_err(|_| unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        Ok(token)
    }).await.map_err(|_| unavailable()).and_then(|result| result);
    connection.release().await;
    result
}

pub(super) async fn consume(
    state: &AppState,
    binding: &BrowserBinding,
    action: Action,
    headers: &HeaderMap,
    token: &str,
) -> Result<(), ContactError> {
    if token.len() != 43 || input::cookie(headers, COOKIE)?.as_deref() != Some(token) {
        return Err(invalid());
    }
    let digest = sha256_digest(token.as_bytes());
    let namespace = binding.form_namespace(&prefix(state), action.label());
    let mut connection = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| unavailable())?;
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        crate::organizations::request_work::async_store::admit_current_commit().map_err(|_| unavailable())?;
        let valid:Option<bool>=sqlx::query_scalar("DELETE FROM aegaeon.runtime_csrf_tokens WHERE namespace=$1 AND token_digest=$2 RETURNING expires_at>clock_timestamp()")
            .bind(namespace).bind(digest.as_slice()).fetch_optional(connection.as_mut().map_err(|_| unavailable())?).await.map_err(|_| unavailable())?;
        if valid!=Some(true) { return Err(invalid()); }
        Ok(())
    }).await.map_err(|_| unavailable()).and_then(|result| result);
    connection.release().await;
    result
}
