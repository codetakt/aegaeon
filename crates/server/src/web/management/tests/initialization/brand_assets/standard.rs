use super::rollout::{check, select_image, store};
use crate::web::{
    build_router,
    test_support::{
        setup_test_environment, test_admin_pool, test_app_state_from_owned_pool, TestEnvironment,
        TestResult,
    },
};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL primary"]
async fn pg_standard_brand_assets_pin_startup_selection_without_owned_dispatch() -> TestResult {
    let (control, runtime, name) = super::super::database().await?;
    let result = exercise(&runtime).await;
    super::super::cleanup(control, runtime, &name).await?;
    result
}

async fn exercise(pool: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    startup_during_primary_lock(pool, &env).await?;
    let foreign = setup_test_environment(pool).await?;
    let png = store(pool, &env, 60).await?;
    let staged = store(pool, &env, 80).await?;
    let other = store(pool, &foreign, 90).await?;
    select_image(pool, &foreign, &other, 2).await?;
    let state = test_app_state_from_owned_pool(pool.clone(), &env).await?;
    let app = build_router(state);
    check(&app, &png, 404).await?;
    select_image(pool, &env, &png, 2).await?;
    check(&app, &png, 200).await?;
    check(&app, &staged, 404).await?;
    check(&app, &other, 404).await?;
    let cached = app
        .clone()
        .oneshot(
            Request::get(format!("/assets/branding/{png}.png"))
                .header(header::IF_NONE_MATCH, format!("\"{png}\""))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);

    let admin = test_admin_pool(pool).await?;
    let selected: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT deployment_id,generation FROM aegaeon_lifecycle.current WHERE singleton",
    )
    .fetch_optional(&admin)
    .await?;
    assert!(
        selected.is_none(),
        "fixture must start without a lifecycle selection"
    );
    let deployment = Uuid::new_v4();
    let first = Uuid::new_v4();
    sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,NULL,$2,$3)")
        .bind(deployment)
        .bind(first)
        .bind(Uuid::new_v4())
        .execute(&admin)
        .await?;
    check(&app, &png, 503).await?;
    let app = build_router(test_app_state_from_owned_pool(pool.clone(), &env).await?);
    check(&app, &png, 200).await?;
    sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,$2,$3,$4)")
        .bind(deployment)
        .bind(first)
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&admin)
        .await?;
    check(&app, &png, 503).await?;
    admin.close().await;
    Ok(())
}

async fn startup_during_primary_lock(pool: &PgPool, env: &TestEnvironment) -> TestResult {
    let admin = test_admin_pool(pool).await?;
    let mut holder = admin.begin().await?;
    sqlx::query("LOCK TABLE aegaeon_lifecycle.current IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await?;
    let options = pool
        .connect_options()
        .as_ref()
        .clone()
        .options([("lock_timeout", "250ms")]);
    let starting = sqlx::postgres::PgPoolOptions::new()
        .connect_with(options)
        .await?;
    let result = test_app_state_from_owned_pool(starting.clone(), env).await;
    holder.rollback().await?;
    admin.close().await;
    let error = result
        .err()
        .ok_or("standard startup succeeded without binding the primary")?;
    let code = error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .and_then(sqlx::error::DatabaseError::code);
    assert_eq!(code.as_deref(), Some("55P03"));
    assert!(starting.is_closed(), "startup must release its failed pool");
    Ok(())
}
