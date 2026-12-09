use super::*;
use crate::config::RuntimeStateNamespace;
use crate::web::management::brand_assets::normalization;
use crate::web::management::tests::initialization::palette::operator_management;
use crate::web::management::ManagementState;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, Semaphore};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_brand_upload_rejects_busy_workers_and_retains_slots_after_cancellation(
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = scenario(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

async fn scenario(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let first_env = RuntimeStateNamespace::from_environment_id(init.environment_id);
    let other_env = RuntimeStateNamespace::from_environment_id(Uuid::new_v4());
    let first_state = ManagementState::try_from_env_with_database(pool, &first_env).await?;
    let other_state = ManagementState::try_from_env_with_database(pool, &other_env).await?;
    assert!(Arc::ptr_eq(
        &first_state.brand_normalizers,
        &other_state.brand_normalizers
    ));

    let mgmt = operator_management(pool, init.environment_id).await?;
    let slots = mgmt.brand_normalizers.clone();
    let (app, cookie) = login_with_management_state(pool, mgmt).await?;
    let path = format!(
        "/api/v1/teams/{}/environments/{}/brandAssets",
        init.team_id, init.environment_id
    );
    let post = |cookie| request(&path, json!({"png":fixture(17)}), cookie, ORIGIN, true);

    let (first, release_first) = hold_worker(slots.clone()).await?;
    let (second, release_second) = hold_worker(slots.clone()).await?;
    send(&app, post(""), StatusCode::UNAUTHORIZED).await?;
    let (busy, _) = send(&app, post(&cookie), StatusCode::TOO_MANY_REQUESTS).await?;
    assert_eq!(busy["errorCode"], "too_many_requests");
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    send(&app, post(&cookie), StatusCode::TOO_MANY_REQUESTS).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.hosted_brand_assets WHERE environment_id=$1",
    )
    .bind(init.environment_id)
    .fetch_one(pool)
    .await?;
    assert_eq!(count, 0);

    release_first
        .send(())
        .map_err(|()| "first worker stopped")?;
    drop(tokio::time::timeout(Duration::from_secs(5), slots.acquire()).await??);
    send(&app, post(&cookie), StatusCode::CREATED).await?;
    release_second
        .send(())
        .map_err(|()| "second worker stopped")?;
    assert!(second.await?.is_ok());
    assert_eq!(slots.available_permits(), 2);
    Ok(())
}

type HeldWorker = (
    tokio::task::JoinHandle<Result<Vec<u8>, axum::response::Response>>,
    oneshot::Sender<()>,
);

async fn hold_worker(slots: Arc<Semaphore>) -> Result<HeldWorker, Box<dyn std::error::Error>> {
    let (started, running) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    let worker = tokio::spawn(async move {
        normalization::run(&slots, "test-upload", move || {
            let _ = started.send(());
            let _ = resume.blocking_recv();
            crate::hosted_brand_asset::canonicalize_upload(&fixture(18))
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), running).await??;
    Ok((worker, release))
}
