mod browser;
mod continuation;
mod cookie_slot;
mod fixture;
mod registration_snapshot;
mod rejection;
mod retention;
use crate::web::test_support::{
    cleanup_test_environment, finish_test, setup_test_environment, test_pg_pool, TestResult,
};
use fixture::*;

async fn scenario(name: &str) -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let fixture = Fixture::new(&pool, &env).await?;
        match name {
            "cookie_slot" => cookie_slot::replacement(&fixture).await,
            "continuation" => continuation::hint_expiry(&fixture).await,
            "registration_replacement" => continuation::registration_replacement(&fixture).await,
            "registration_snapshot" => registration_snapshot::after_writer_commit(&fixture).await,
            "browser" => browser::sessions(&fixture).await,
            "locale" => {
                let replica = crate::web::test_support::test_app_state(pool.clone(), &env).await?;
                browser::locale(&fixture, &replica).await
            }
            "bindings" => rejection::bindings(&fixture).await,
            "admission" => rejection::admission(&fixture).await,
            "retention" => retention::limits(&fixture).await,
            "failures" => rejection::failures(&fixture).await,
            _ => browser::upstream(&fixture).await,
        }
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_real_router_session_scope_and_get_post_parity(
) -> TestResult {
    scenario("browser").await
}
#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_real_router_binding_expiry_replay_and_races() -> TestResult
{
    scenario("bindings").await
}
#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_real_router_input_and_client_admission() -> TestResult {
    scenario("admission").await
}
#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_bounded_admission_retains_decisions_and_prunes_expiry(
) -> TestResult {
    scenario("retention").await
}
#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_fail_closed_storage_and_policy_changes() -> TestResult {
    scenario("failures").await
}
#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_preserves_upstream_relay_and_cookie_headers() -> TestResult
{
    scenario("upstream").await
}

#[tokio::test]
#[ignore = "requires private PostgreSQL and Redis"]
async fn shared_redis_logout_confirmation_bounded_cookie_and_neutral_requester() -> TestResult {
    scenario("cookie_slot").await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn shared_redis_logout_locale_survives_confirmation_and_replica_change() -> TestResult {
    scenario("locale").await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn shared_redis_logout_minimal_continuation_preserves_entry_hint_time() -> TestResult {
    scenario("continuation").await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn shared_redis_logout_minimal_continuation_rejects_replacement_registration() -> TestResult {
    scenario("registration_replacement").await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn shared_redis_logout_registration_check_sees_committed_metadata_after_lock_wait(
) -> TestResult {
    scenario("registration_snapshot").await
}
