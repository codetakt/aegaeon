//! Bounded storage for short-lived authorization continuations.
//!
//! Counts and insertion share an environment/type advisory lock and transaction. Completed
//! rows remain in the window so consumption cannot refund the insertion budget.
use crate::config::AuthorizationAdmissionLimits;
use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const CLEANUP_BATCH: i64 = 512;
const MAX_URI_BYTES: usize = 32_768;
pub(super) const MAX_SNAPSHOT_BYTES: usize = 65_536;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Login,
    Consent,
    Logout,
}

impl Kind {
    fn table(self) -> &'static str {
        match self {
            Self::Login => "aegaeon.authorization_logins",
            Self::Consent => "aegaeon.authorization_consents",
            Self::Logout => "aegaeon.logout_confirmations",
        }
    }
}

fn error(status: StatusCode, code: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(crate::oauth_error::json_body(code, Some(description))),
    )
        .into_response();
    crate::util::apply_no_cache_headers(&mut response);
    if status == StatusCode::TOO_MANY_REQUESTS {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("60"),
        );
    }
    response
}

fn unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "authorization transaction storage is unavailable",
    )
}

async fn prune(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    kind: Kind,
) -> Result<u64, sqlx::Error> {
    // The table identifier is an enum constant, never request data. SKIP LOCKED
    // lets cleanup yield to a transaction that is completing a live request.
    // Materialize once: a nested-loop semi join may otherwise rescan the locking
    // subquery after deletions and select more than CLEANUP_BATCH distinct rows.
    let sql = format!(
        "WITH expired AS MATERIALIZED (
        SELECT id FROM {table} WHERE environment_id=$1 AND expires_at<=statement_timestamp()
        ORDER BY expires_at,id LIMIT $2 FOR UPDATE SKIP LOCKED)
        DELETE FROM {table} WHERE id IN (SELECT id FROM expired)",
        table = kind.table()
    );
    Ok(sqlx::query(&sql)
        .bind(environment)
        .bind(CLEANUP_BATCH)
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

#[cfg(test)]
pub(super) async fn begin(
    pool: &PgPool,
    environment: Uuid,
    kind: Kind,
    uri: &str,
    snapshot: &Value,
) -> Result<Transaction<'static, Postgres>, Response> {
    begin_with_limits(
        pool,
        environment,
        kind,
        uri,
        snapshot,
        &AuthorizationAdmissionLimits::default(),
    )
    .await
}

#[cfg(test)]
pub(super) async fn begin_with_limits(
    pool: &PgPool,
    environment: Uuid,
    kind: Kind,
    uri: &str,
    snapshot: &Value,
    limits: &AuthorizationAdmissionLimits,
) -> Result<Transaction<'static, Postgres>, Response> {
    validate_input(uri, snapshot)?;
    let tx = pool.begin().await.map_err(|_| unavailable())?;
    prepare(tx, environment, kind, limits).await
}

pub(super) async fn begin_on_connection_with_limits<'a>(
    connection: &'a mut crate::dcr_persistence::admitted_connection::AdmittedConnection,
    environment: Uuid,
    kind: Kind,
    uri: &str,
    snapshot: &Value,
    limits: &AuthorizationAdmissionLimits,
) -> Result<Transaction<'a, Postgres>, Response> {
    validate_input(uri, snapshot)?;
    let tx = connection.begin().await.map_err(|_| unavailable())?;
    prepare(tx, environment, kind, limits).await
}

pub(super) fn validate_input(uri: &str, snapshot: &Value) -> Result<(), Response> {
    if uri.len() > MAX_URI_BYTES
        || serde_json::to_vec(snapshot)
            .map_err(|_| unavailable())?
            .len()
            > MAX_SNAPSHOT_BYTES
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "authorization transaction exceeds the storage size limit",
        ));
    }
    Ok(())
}

async fn prepare<'a>(
    mut tx: Transaction<'a, Postgres>,
    environment: Uuid,
    kind: Kind,
    limits: &AuthorizationAdmissionLimits,
) -> Result<Transaction<'a, Postgres>, Response> {
    // Counts must observe commits made before this admission acquired the lock,
    // even when the database/pool default would retain an earlier snapshot.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    sqlx::query("SELECT set_config('statement_timeout', LEAST(COALESCE(NULLIF(setting::bigint,0),2000),2000)::text, true) FROM pg_settings WHERE name='statement_timeout'")
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    // Advisory locks do not conflict with the KEY SHARE locks used by FK
    // inserts. Hash collisions only add serialization; all row predicates
    // remain bound to the exact environment and table. Wait within the existing
    // statement deadline, then count in a fresh READ COMMITTED statement.
    let lock_name = format!(
        "aegaeon:authorization-admission:{}:{environment}",
        kind.table()
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(lock_name)
        .execute(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM aegaeon.environments WHERE id=$1)")
            .bind(environment)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| unavailable())?;
    if !exists {
        return Err(unavailable());
    }
    prune(&mut tx, environment, kind)
        .await
        .map_err(|_| unavailable())?;
    let sql = format!("SELECT count(*),count(*) FILTER (WHERE created_at>statement_timestamp()-interval '1 minute')
        FROM (SELECT created_at FROM {} WHERE environment_id=$1 LIMIT $2) bounded_rows", kind.table());
    let (retained, recent): (i64, i64) = sqlx::query_as(&sql)
        .bind(environment)
        .bind(limits.capacity())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| unavailable())?;
    if retained >= limits.capacity() || recent >= limits.per_minute() {
        // Keep bounded expiry work even when no insertion is admitted.
        crate::organizations::request_work::async_store::admit_current_commit()
            .map_err(|_| unavailable())?;
        tx.commit().await.map_err(|_| unavailable())?;
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "authorization transaction limit reached; retry later",
        ));
    }
    Ok(tx)
}

pub(super) async fn admit_source(state: &super::AppState, subject: &str) -> Result<(), Response> {
    // The backend hashes bucket names. Separate from password-login/device
    // namespaces; rotating client IDs cannot reset this source bucket.
    let key = format!("authorization:source:{}:{subject}", state.environment_id);
    match state
        .device
        .local_login_rate_limiter
        .clone()
        .try_check_with_limit_async(key, state.cfg.database.authorization_admission.per_source())
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "authorization request source limit reached; retry later",
        )),
        Err(err) => {
            tracing::error!(error=%err, "authorization request rate limiter unavailable");
            Err(unavailable())
        }
    }
}

/// Remove bounded batches of expired login, consent and logout confirmation records for one issuer environment.
///
/// # Errors
/// Returns a database error; live records remain protected by the expiry predicate.
pub async fn cleanup_expired_authorization_transactions(
    pool: &PgPool,
    environment: Uuid,
) -> Result<u64, sqlx::Error> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = cleanup_on_connection(&mut connection, environment).await;
    connection.release().await;
    result
}

async fn cleanup_on_connection(
    connection: &mut crate::dcr_persistence::admitted_connection::AdmittedConnection,
    environment: Uuid,
) -> Result<u64, sqlx::Error> {
    let mut tx = connection.begin().await?;
    sqlx::query("SELECT set_config('statement_timeout', LEAST(COALESCE(NULLIF(setting::bigint,0),2000),2000)::text, true) FROM pg_settings WHERE name='statement_timeout'")
        .execute(&mut *tx)
        .await?;
    let mut removed = 0;
    for kind in [Kind::Login, Kind::Consent, Kind::Logout] {
        removed += prune(&mut tx, environment, kind).await?;
    }
    crate::organizations::request_work::async_store::admit_current_commit()?;
    tx.commit().await?;
    Ok(removed)
}

#[cfg(test)]
mod tests;
