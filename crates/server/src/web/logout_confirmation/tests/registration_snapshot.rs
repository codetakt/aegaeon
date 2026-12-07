use super::fixture::{Fixture, CLIENT, REDIRECT};
use crate::{
    dcr_persistence::admitted_connection::AdmittedConnection,
    web::{
        logout_confirmation::{continuation, storage},
        test_support::TestResult,
    },
};
use axum::http::Method;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

pub(super) async fn after_writer_commit(f: &Fixture) -> TestResult {
    let state = &f.state;
    let entry = f
        .start(
            Method::GET,
            &[
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
            ],
            None,
        )
        .await?;
    let secret = entry
        .cookie
        .split_once('=')
        .ok_or("missing confirmation cookie")?
        .1;
    let pending = storage::load(state, &entry.token, secret)
        .await
        .map_err(|r| format!("load: {}", r.status()))?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(
                    "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ",
                )
                .execute(conn)
                .await?;
                Ok(())
            })
        })
        .connect_with(state.db_pool.connect_options().as_ref().clone())
        .await?;
    let mut reader = AdmittedConnection::acquire(&pool).await?;
    let (reader_pid, default_isolation): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), current_setting('default_transaction_isolation')")
            .fetch_one(reader.as_mut()?)
            .await?;
    assert_eq!(default_isolation, "repeatable read");
    let mut writer = state.db_pool.begin().await?;
    sqlx::query("SELECT id FROM aegaeon.environments WHERE id=$1 FOR UPDATE")
        .bind(state.environment_id)
        .fetch_one(&mut *writer)
        .await?;
    let added = "https://rp.example/another-signed-out-page";
    let changed = sqlx::query(
        "UPDATE aegaeon.dynamic_client_registrations
        SET post_logout_redirect_uris=array_append(post_logout_redirect_uris,$3)
        WHERE environment_id=$1 AND client_identifier=$2",
    )
    .bind(state.environment_id)
    .bind(CLIENT)
    .bind(added)
    .execute(&mut *writer)
    .await?;
    assert_eq!(changed.rows_affected(), 1);

    let release_writer = async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: bool =
                    sqlx::query_scalar("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
                        .bind(reader_pid)
                        .fetch_one(&mut *writer)
                        .await?;
                if waiting {
                    return Ok::<_, sqlx::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        writer.commit().await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let validate = async {
        let mut tx = storage::begin_registration_check(state, &pending.query, &mut reader)
            .await
            .map_err(|r| format!("check: {}", r.status()))?;
        continuation::registration(state, &mut tx, CLIENT, Some(added))
            .await
            .map_err(|r| format!("added destination: {}", r.status()))?;
        tx.commit().await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::try_join!(release_writer, validate)?;
    reader.release().await;
    pool.close().await;
    Ok(())
}
