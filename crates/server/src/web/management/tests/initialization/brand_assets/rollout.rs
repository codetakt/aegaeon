use crate::{
    organizations::witness::deployment::dispatch::Dispatcher,
    runtime_restart::RuntimeRestartRequest,
    web::{
        build_observed_router,
        test_support::{
            observed_primary, setup_test_environment, test_app_state_from_owned_pool, test_pg_pool,
            TestEnvironment, TestResult,
        },
    },
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with lifecycle activation"]
async fn pg_brand_assets_remain_readable_across_rollout_and_downgrade() -> TestResult {
    let primary = test_pg_pool().await?.ok_or("isolated primary required")?;
    let environment = setup_test_environment(&primary).await?;
    let runtime = observed_primary(&primary, &environment).await?;
    let result = exercise(&primary, &environment, &runtime).await;
    runtime.close().await;
    primary.close().await;
    result
}

async fn exercise(
    primary: &PgPool,
    env: &TestEnvironment,
    runtime: &std::sync::Arc<crate::organizations::lifecycle::Runtime>,
) -> TestResult {
    let a = store(primary, env, 52).await?;
    let b = store(primary, env, 179).await?;
    let foreign = setup_test_environment(primary).await?;
    let c = store(primary, &foreign, 92).await?;
    select_image(primary, env, &a, 2).await?;
    select_image(primary, &foreign, &c, 2).await?;

    let old_state = test_app_state_from_owned_pool(runtime.pool().clone(), env).await?;
    let signalled = old_state.runtime_restart.clone();
    let dispatch = Dispatcher::current(runtime.clone());
    let peer_state = test_app_state_from_owned_pool(runtime.pool().clone(), env).await?;
    let monitor = peer_state.runtime_restart.clone();
    let peer = build_observed_router(peer_state, dispatch.clone());
    let old = build_observed_router(old_state, dispatch.clone());
    check(&old, &a, 200).await?;
    check(&old, &b, 404).await?;
    check(&old, &c, 404).await?;

    select_image(primary, env, &b, 3).await?;
    let new_state = test_app_state_from_owned_pool(runtime.pool().clone(), env).await?;
    let returning = new_state.runtime_restart.clone();
    let new = build_observed_router(new_state, dispatch);
    signalled.request_restart(RuntimeRestartRequest::runtime_critical_mutation(
        "presentation",
        env.issuer_host.as_str(),
        "configuration_version_activate",
    ));
    monitor.request_restart(RuntimeRestartRequest::runtime_authority_drift(
        "presentation",
        env.issuer_host.as_str(),
        "runtime_config_monitor",
    ));
    check_both(&old, &new, [&a, &b]).await?;
    check_both(&peer, &new, [&a, &b]).await?;
    check(&peer, &c, 404).await?;
    select_image(primary, env, &a, 4).await?;
    returning.request_restart(RuntimeRestartRequest::runtime_authority_drift(
        "downgrade",
        env.issuer_host.as_str(),
        "runtime_authority_database",
    ));
    check_both(&old, &new, [&a, &b]).await?;
    check(&new, &c, 404).await?;
    runtime.pool().close().await;
    check(&old, &a, 503).await?;
    check(&new, &b, 503).await?;
    check(&peer, &a, 503).await?;
    Ok(())
}

pub(super) async fn store(pool: &PgPool, env: &TestEnvironment, shade: u8) -> TestResult<String> {
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
        encoder.set_color(png::ColorType::Grayscale);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&[shade])?;
        writer.finish()?;
    }
    let png = crate::hosted_brand_asset::canonicalize_png(&bytes).map_err(|_| "PNG fixture")?;
    let digest = aegaeon_crypto::hash::sha256_hex(&png);
    sqlx::query(
        "INSERT INTO aegaeon.hosted_brand_assets(environment_id,digest,png) VALUES($1,$2,$3)",
    )
    .bind(env.environment_id)
    .bind(&digest)
    .bind(png)
    .execute(pool)
    .await?;
    Ok(digest)
}

pub(super) async fn select_image(
    pool: &PgPool,
    env: &TestEnvironment,
    digest: &str,
    version: i64,
) -> TestResult {
    let mut tx = pool.begin().await?;
    let (base, mut doc): (Uuid,serde_json::Value) = sqlx::query_as(
        "SELECT configuration_version_id,configuration_document FROM aegaeon.active_runtime_environments WHERE environment_id=$1")
        .bind(env.environment_id).fetch_one(&mut *tx).await?;
    doc["presentation"] = serde_json::json!({"assets":{"lightLogo":digest,"darkLogo":digest}});
    sqlx::query("UPDATE aegaeon.configuration_versions SET status='ARCHIVED' WHERE id=$1")
        .bind(base)
        .execute(&mut *tx)
        .await?;
    let next:Uuid = sqlx::query_scalar("INSERT INTO aegaeon.configuration_versions(environment_id,version_number,base_configuration_version_id,configuration_hash,status,configuration_document)
        VALUES($1,$2,$3,$4,'ACTIVE',$5) RETURNING id")
        .bind(env.environment_id).bind(version).bind(base).bind(format!("revision-{version}")).bind(doc).fetch_one(&mut *tx).await?;
    sqlx::query("UPDATE aegaeon.environments SET active_configuration_version_id=$1 WHERE id=$2")
        .bind(next)
        .bind(env.environment_id)
        .execute(&mut *tx)
        .await?;
    crate::web::management::brand_assets::pins::publish(
        &mut tx,
        env.environment_id,
        next,
        "asset-rollout",
    )
    .await
    .map_err(|response| format!("publishing image references returned {}", response.status()))?;
    tx.commit().await?;
    Ok(())
}

async fn check_both(old: &Router, new: &Router, digests: [&str; 2]) -> TestResult {
    for router in [old, new] {
        for digest in digests {
            check(router, digest, 200).await?;
        }
    }
    Ok(())
}

pub(super) async fn check(router: &Router, digest: &str, expected: u16) -> TestResult {
    let response = router
        .clone()
        .oneshot(Request::get(format!("/assets/branding/{digest}.png")).body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::from_u16(expected)?);
    if expected == 200 {
        let body = to_bytes(response.into_body(), 262144).await?;
        assert_eq!(aegaeon_crypto::hash::sha256_hex(&body), digest);
    } else {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    Ok(())
}
