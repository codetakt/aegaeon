use super::*;
use crate::web::test_support::test_admin_pool;
use sqlx::{Postgres, Transaction};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated PostgreSQL database with CREATEDB"]
async fn pg_reviewed_palette_activation_orders_session_withdrawal() -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = race(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

async fn race(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let (app, cookie) = operator_app(pool, init.environment_id).await?;
    let versions = format!(
        "/api/v1/teams/{}/environments/{}/configurationVersions",
        init.team_id, init.environment_id
    );
    let mut document: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(init.configuration_version_id)
    .fetch_one(pool)
    .await?;
    let mut colors = crate::web::presentation::fixture_palette();
    colors["light"]["primary"] = json!("#5ca6b6");
    document["presentation"] = json!({"colors": colors});
    let (draft, _) = send(
        &app,
        request(
            &versions,
            json!({
                "baseConfigurationVersionId": init.configuration_version_id,
                "configurationDocument": document,
                "previewPaletteWarnings": true,
            }),
            &cookie,
            "https://admin.aegaeon.test",
            true,
        ),
        StatusCode::CREATED,
    )
    .await?;
    let id = Uuid::parse_str(draft["id"].as_str().ok_or("missing draft")?)?;
    let path = format!("{versions}/{id}");
    let (_, tag) = send(&app, read(&path, &cookie), StatusCode::OK).await?;
    let tag = tag.ok_or("missing ETag")?;
    let activate = |cookie: &str| {
        let mut req = request(
            &format!("{path}/activate"),
            json!({"paletteAcknowledgmentReason":"Review primary labels"}),
            cookie,
            "https://admin.aegaeon.test",
            true,
        );
        req.headers_mut().insert(IF_MATCH, tag.clone());
        req
    };
    let admin = test_admin_pool(pool).await?;
    let mut deleting = pool.begin().await?;
    let blocker = backend(&mut deleting).await?;
    assert_eq!(delete_session(&mut deleting, &cookie).await?, 1);
    let rejected = send(&app, activate(&cookie), StatusCode::UNAUTHORIZED);
    let commit_delete = async {
        wait_for_blocker(&admin, blocker, "%runtime_management_sessions%FOR SHARE%").await?;
        deleting.commit().await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::try_join!(rejected, commit_delete)?;
    let unchanged: bool = sqlx::query_scalar(
        "SELECT status='DRAFT' AND palette_acknowledgment IS NULL
         FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    assert!(unchanged);

    // A transaction-local barrier after the endpoint's final session check
    // makes the opposite order observable before the activation commits.
    sqlx::raw_sql(
        "CREATE FUNCTION public.wait_test_palette_commit() RETURNS trigger LANGUAGE plpgsql AS $f$
        BEGIN PERFORM pg_advisory_xact_lock(391,509); RETURN NULL; END $f$;
        CREATE CONSTRAINT TRIGGER test_palette_commit AFTER UPDATE ON aegaeon.configuration_versions
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.palette_acknowledgment IS NOT NULL)
        EXECUTE FUNCTION public.wait_test_palette_commit()",
    )
    .execute(&admin)
    .await?;
    let (live, second_cookie) = operator_app(pool, init.environment_id).await?;
    let mut gate = pool.begin().await?;
    let gate_pid = backend(&mut gate).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(391,509)")
        .execute(&mut *gate)
        .await?;
    let accept = send(&live, activate(&second_cookie), StatusCode::OK);
    let revoke = async {
        let activating = wait_for_blocker(&admin, gate_pid, "COMMIT%").await?;
        let mut deleting = pool.begin().await?;
        let delete = async {
            assert_eq!(delete_session(&mut deleting, &second_cookie).await?, 1);
            deleting.commit().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let release = async {
            wait_for_blocker(
                &admin,
                activating,
                "DELETE FROM aegaeon.runtime_management_sessions%",
            )
            .await?;
            gate.commit().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        tokio::try_join!(delete, release)?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::try_join!(accept, revoke)?;
    let acknowledged: bool = sqlx::query_scalar(
        "SELECT status='ACTIVE' AND palette_acknowledgment IS NOT NULL
         FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    assert!(acknowledged);
    admin.close().await;
    Ok(())
}

async fn backend(tx: &mut Transaction<'_, Postgres>) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
}

async fn delete_session(
    tx: &mut Transaction<'_, Postgres>,
    cookie: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    let sid = cookie
        .strip_prefix("aegaeon_admin_session=")
        .ok_or("fixture session cookie missing")?;
    Ok(
        sqlx::query("DELETE FROM aegaeon.runtime_management_sessions WHERE token_digest=$1")
            .bind(aegaeon_crypto::hash::sha256_digest(sid.as_bytes()).as_slice())
            .execute(&mut **tx)
            .await?
            .rows_affected(),
    )
}

async fn wait_for_blocker(
    pool: &PgPool,
    blocker: i32,
    query: &str,
) -> Result<i32, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
                 AND $1=ANY(pg_blocking_pids(pid)) AND query ILIKE $2",
            )
            .bind(blocker)
            .bind(query)
            .fetch_optional(pool)
            .await?;
            if let Some(pid) = waiting {
                return Ok::<_, sqlx::Error>(pid);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??)
}
