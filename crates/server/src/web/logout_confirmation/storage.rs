use super::{continuation, invalid, unavailable, Browser};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::web::{
    authorization_transactions::{self, Kind},
    logout_context::LogoutQuery,
    AppState,
};
use axum::response::Response;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sqlx::Row;
use uuid::Uuid;

pub(super) fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(value.as_bytes()))
}

fn random_secret() -> Result<String, Response> {
    let mut bytes = [0u8; 32];
    aegaeon_crypto::rand::fill_random(&mut bytes).map_err(|_| unavailable("entropy"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) struct Pending {
    id: Uuid,
    sealed: Vec<u8>,
    pub(super) query: continuation::Continuation,
}

pub(super) async fn create(
    state: &AppState,
    query: &LogoutQuery,
    client_id: Option<&str>,
    checked_at: i64,
    session: &Browser,
) -> Result<(String, String), Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable("owned_storage"))?;
    let snapshot = serde_json::to_value(query).map_err(|_| unavailable("snapshot"))?;
    let token = random_secret()?;
    let browser = random_secret()?;
    let id = Uuid::new_v4();
    let mut tx = authorization_transactions::begin_on_connection_with_limits(
        &mut connection,
        state.environment_id,
        Kind::Logout,
        "",
        &snapshot,
        &state.cfg.database.authorization_admission,
    )
    .await?;
    let redirect = query.post_logout_redirect_uri.as_deref();
    let registration = match client_id {
        Some(client) => Some(continuation::registration(state, &mut tx, client, redirect).await?),
        None if redirect.is_none() => None,
        None => return Err(invalid()),
    };
    let checked = continuation::Continuation {
        registration,
        post_logout_redirect_uri: query.post_logout_redirect_uri.clone(),
        state: redirect.and(query.state.as_deref()).map(str::to_owned),
        ui_locales: query.ui_locales.clone(),
        hint_verified: query.id_token_hint.is_some(),
        verified_at: checked_at,
        entry_session: session.subject_reference(),
    };
    let sealed = continuation::seal(state, id, &browser, &checked)?;
    sqlx::query(
        "INSERT INTO aegaeon.logout_confirmations
        (environment_id,issuer,token_sha256,browser_sha256,verified_continuation,id,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,statement_timestamp()+interval '5 minutes')",
    )
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(digest(&token))
    .bind(digest(&browser))
    .bind(sealed)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable("transaction_insert"))?;
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable("commit_admission"))?;
    tx.commit()
        .await
        .map_err(|_| unavailable("transaction_commit"))?;
    connection.release().await;
    Ok((token, browser))
}

pub(super) async fn load(state: &AppState, token: &str, secret: &str) -> Result<Pending, Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable("owned_storage"))?;
    let row = sqlx::query(
        "SELECT id,verified_continuation FROM aegaeon.logout_confirmations
        WHERE environment_id=$1 AND issuer=$2 AND token_sha256=$3 AND browser_sha256=$4
        AND verified_continuation IS NOT NULL
        AND decision IS NULL AND expires_at>statement_timestamp()",
    )
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(digest(token))
    .bind(digest(secret))
    .fetch_optional(
        connection
            .as_mut()
            .map_err(|_| unavailable("owned_storage"))?,
    )
    .await
    .map_err(|_| unavailable("transaction_load"))?
    .ok_or_else(invalid)?;
    let sealed: Vec<u8> = row
        .try_get("verified_continuation")
        .map_err(|_| unavailable("continuation_load"))?;
    let id = row
        .try_get("id")
        .map_err(|_| unavailable("transaction_id"))?;
    let query = continuation::open(state, id, secret, &sealed)?;
    let tx = begin_registration_check(state, &query, &mut connection).await?;
    tx.commit()
        .await
        .map_err(|_| unavailable("registration_lookup"))?;
    connection.release().await;
    Ok(Pending { id, sealed, query })
}

pub(super) async fn begin_registration_check<'a>(
    state: &AppState,
    query: &continuation::Continuation,
    connection: &'a mut AdmittedConnection,
) -> Result<sqlx::Transaction<'a, sqlx::Postgres>, Response> {
    let mut tx = connection
        .begin()
        .await
        .map_err(|_| unavailable("owned_storage"))?;
    // The registration read needs a fresh snapshot after the Environment lock is acquired.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable("registration_lookup"))?;
    query.check_registration(state, &mut tx).await?;
    Ok(tx)
}

async fn begin_decision<'a>(
    state: &AppState,
    pending: &Pending,
    browser: &Browser,
    connection: &'a mut AdmittedConnection,
) -> Result<sqlx::Transaction<'a, sqlx::Postgres>, Response> {
    pending.query.check_browser(browser)?;
    begin_registration_check(state, &pending.query, connection).await
}

pub(super) async fn present(
    state: &AppState,
    pending: &Pending,
    browser: &Browser,
) -> Result<(), Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable("owned_storage"))?;
    let mut tx = begin_decision(state, pending, browser, &mut connection).await?;
    let count = sqlx::query("UPDATE aegaeon.logout_confirmations
        SET presented_at=COALESCE(presented_at,statement_timestamp()), session_sha256=$4,subject=$5
        WHERE id=$1 AND environment_id=$2 AND issuer=$3 AND verified_continuation=$6
        AND decision IS NULL AND expires_at>statement_timestamp()
        AND (presented_at IS NULL OR (session_sha256 IS NOT DISTINCT FROM $4 AND subject IS NOT DISTINCT FROM $5))")
        .bind(pending.id).bind(state.environment_id).bind(state.issuer.as_str())
        .bind(browser.digest()).bind(browser.subject_reference()).bind(&pending.sealed)
        .execute(&mut *tx).await.map_err(|_| unavailable("presentation_bind"))?.rows_affected();
    if count != 1 {
        return Err(invalid());
    }
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable("commit_admission"))?;
    tx.commit()
        .await
        .map_err(|_| unavailable("presentation_commit"))?;
    connection.release().await;
    Ok(())
}

pub(super) async fn consume(
    state: &AppState,
    pending: &Pending,
    browser: &Browser,
    token: &str,
    secret: &str,
    decision: &str,
) -> Result<(), Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| unavailable("owned_storage"))?;
    let mut tx = begin_decision(state, pending, browser, &mut connection).await?;
    let count = sqlx::query(
        "UPDATE aegaeon.logout_confirmations SET decision=$1,decided_at=statement_timestamp()
        WHERE id=$2 AND environment_id=$3 AND issuer=$4 AND verified_continuation=$5
        AND token_sha256=$6 AND browser_sha256=$7 AND presented_at IS NOT NULL
        AND session_sha256 IS NOT DISTINCT FROM $8 AND subject IS NOT DISTINCT FROM $9
        AND decision IS NULL AND expires_at>statement_timestamp()",
    )
    .bind(decision)
    .bind(pending.id)
    .bind(state.environment_id)
    .bind(state.issuer.as_str())
    .bind(&pending.sealed)
    .bind(digest(token))
    .bind(digest(secret))
    .bind(browser.digest())
    .bind(browser.subject_reference())
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable("decision_consume"))?
    .rows_affected();
    if count != 1 {
        return Err(invalid());
    }
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| unavailable("commit_admission"))?;
    tx.commit()
        .await
        .map_err(|_| unavailable("decision_commit"))?;
    connection.release().await;
    Ok(())
}
