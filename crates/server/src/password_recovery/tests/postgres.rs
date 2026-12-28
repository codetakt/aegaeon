use super::*;
use crate::organizations::{
    lifecycle::{tests::wait_runtime_release, Limits, Runtime, Selection},
    request_work::CapacityClass,
};
use crate::password_recovery::budgets::{consume, test_address_bucket, Attempt};
use crate::web::test_support::{
    setup_test_environment, test_admin_pool, test_pg_pool, TestEnvironment, TestResult,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and actual generation supplier"]
async fn pg_recovery_budgets_bound_atomic_current_and_restart_persistent() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let result = exercise(&pool, &admin).await;
    admin.close().await;
    pool.close().await;
    result
}

async fn configure(
    admin: &PgPool,
    env: &TestEnvironment,
    selection: Selection,
    key: &BudgetKey,
) -> TestResult {
    let _ring =
        crate::contact_primitives::verification::configure_browser_test(admin, env, selection)
            .await?;
    let mut doc: serde_json::Value = sqlx::query_scalar("SELECT configuration_document FROM aegaeon.configuration_versions WHERE environment_id=$1 AND status='ACTIVE'")
        .bind(env.environment_id).fetch_one(admin).await?;
    let mut recovery = doc["contactVerification"].clone();
    recovery
        .as_object_mut()
        .ok_or("configuration object")?
        .remove("authentication");
    recovery["budgetKeySha256"] = key.pin().into();
    doc["passwordRecovery"] = recovery;
    doc.as_object_mut()
        .ok_or("configuration object")?
        .remove("contactVerification");
    let parsed = crate::runtime_configuration::parse_configuration_document_v1(&doc)?;
    assert!(parsed.contact_verification.is_none());
    let policy = parsed.password_recovery.ok_or("recovery policy")?;
    policy.validate(&parsed.policy)?;
    for ttl in [0, 59, 901, u32::MAX] {
        let mut bad = policy.clone();
        bad.proof_ttl_seconds = ttl;
        assert!(bad.validate(&parsed.policy).is_err());
    }
    let mut bad = doc.clone();
    bad["passwordRecovery"]["secretKey"] = "forbidden".into();
    assert!(crate::runtime_configuration::parse_configuration_document_v1(&bad).is_err());
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$1 WHERE environment_id=$2 AND status='ACTIVE'")
        .bind(doc).bind(env.environment_id).execute(admin).await?;
    Ok(())
}

async fn exercise(pool: &PgPool, admin: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    let previous: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT deployment_id,generation FROM aegaeon_lifecycle.current")
            .fetch_optional(admin)
            .await?;
    let mut selection =
        Selection::new(previous.map_or_else(Uuid::new_v4, |v| v.0), Uuid::new_v4())?;
    wait_runtime_release(admin).await?;
    sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,$2,$3,$4)")
        .bind(selection.deployment_id())
        .bind(previous.map(|v| v.1))
        .bind(selection.generation())
        .bind(Uuid::new_v4())
        .execute(admin)
        .await?;
    let key = BudgetKey::new(Zeroizing::new([7; 32]));
    configure(admin, &env, selection, &key).await?;
    for pass in 0..3 {
        let runtime = Runtime::checked(
            selection,
            PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(5)),
            pool.connect_options().as_ref().clone(),
            vec![(env.environment_id, env.issuer_url.clone())],
            Limits {
                ordinary: 8,
                revocation: 1,
                snapshot: 1,
            },
        )
        .await?;
        let selected = runtime.pool().clone();
        let worker_admin = admin.clone();
        let environment = env.environment_id;
        let result = runtime
            .start(
                Some(environment),
                CapacityClass::Ordinary,
                move || async move {
                    cases(&selected, &worker_admin, environment, pass)
                        .await
                        .map_err(|e| e.to_string())
                },
            )?
            .result()
            .await?;
        runtime.close().await;
        wait_runtime_release(admin).await?;
        result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        if pass == 0 {
            let next = Selection::new(selection.deployment_id(), Uuid::new_v4())?;
            sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,$2,$3,$4)")
                .bind(selection.deployment_id())
                .bind(selection.generation())
                .bind(next.generation())
                .bind(Uuid::new_v4())
                .execute(admin)
                .await?;
            selection = next;
        }
        if pass == 1 {
            configure(
                admin,
                &env,
                selection,
                &BudgetKey::new(Zeroizing::new([8; 32])),
            )
            .await?;
        }
    }
    Ok(())
}

fn request(environment: Uuid, address: &str) -> Attempt<'_> {
    Attempt {
        environment,
        stage: Stage::Request,
        address,
        source: std::net::Ipv4Addr::LOCALHOST.into(),
        account: None,
    }
}

async fn count(pool: &PgPool, env: Uuid) -> TestResult<i64> {
    Ok(sqlx::query_scalar("SELECT COALESCE(sum(attempts),0)::bigint FROM aegaeon.runtime_security_budgets WHERE namespace LIKE $1")
        .bind(format!("password-recovery:v1:{env}:%")).fetch_one(pool).await?)
}

async fn cases(pool: &PgPool, admin: &PgPool, environment: Uuid, pass: u32) -> TestResult {
    let key = BudgetKey::new(Zeroizing::new([7; 32]));
    let address = "Exact+tag@EXAMPLE.test";
    if pass == 2 {
        let before = count(admin, environment).await?;
        assert!(consume(
            pool,
            &BudgetKey::new(Zeroizing::new([8; 32])),
            request(environment, address)
        )
        .await
        .is_err());
        assert_eq!(before, count(admin, environment).await?);
        return Ok(());
    }
    if pass == 1 {
        assert!(!consume(pool, &key, request(environment, "exact+tag@example.test")).await?);
        return Ok(());
    }
    for _ in 0..10 {
        assert!(consume(pool, &key, request(environment, address)).await?);
    }
    let before = count(admin, environment).await?;
    assert_eq!(before, 30);
    assert!(
        !consume(
            pool,
            &key,
            request(environment, "  eXACT+TAG@example.test\t")
        )
        .await?
    );
    assert_eq!(
        count(admin, environment).await?,
        before,
        "saturated address must roll back aggregate/source charges"
    );
    assert!(consume(
        pool,
        &BudgetKey::new(Zeroizing::new([8; 32])),
        request(environment, address)
    )
    .await
    .is_err());
    assert_eq!(count(admin, environment).await?, before);
    // A second independent budget domain is unaffected by the request cap.
    let mut verify = request(environment, address);
    verify.stage = Stage::Verification;
    assert!(consume(pool, &key, verify).await?);
    // Distinct addresses can intentionally share a bounded request bucket. These
    // cases each need a fresh bucket in this randomly generated Environment.
    let mut used = std::collections::BTreeSet::from([test_address_bucket(
        &key,
        environment,
        &crate::contact_primitives::comparison_key(address)?,
    )]);
    let mut addresses = (0..4096)
        .map(|index| format!("budget-{index}@example.test"))
        .filter(|candidate| used.insert(test_address_bucket(&key, environment, candidate)));
    let cancelled = addresses
        .next()
        .ok_or("missing cancellation fixture bucket")?;
    let parallel = addresses
        .next()
        .ok_or("missing concurrent fixture bucket")?;
    cancelled_charge(pool, admin, environment, &key, &cancelled).await?;
    for _ in 0..9 {
        assert!(consume(pool, &key, request(environment, &parallel)).await?);
    }
    let parallel_uppercase = parallel.to_ascii_uppercase();
    let (left, right) = tokio::join!(
        consume(pool, &key, request(environment, &parallel)),
        consume(pool, &key, request(environment, &parallel_uppercase))
    );
    assert_eq!(
        u8::from(left?) + u8::from(right?),
        1,
        "one final slot across concurrent transactions"
    );
    account_cases(pool, admin, environment, &key).await?;
    Ok(())
}

async fn cancelled_charge(
    pool: &PgPool,
    admin: &PgPool,
    environment: Uuid,
    key: &BudgetKey,
    address: &str,
) -> TestResult {
    // Hold the actual aggregate row, cancel while PostgreSQL waits, and verify
    // rollback. The fixture never substitutes an in-memory/mock supplier.
    let namespace = format!("password-recovery:v1:{environment}:request:aggregate");
    let mut blocker = admin.begin().await?;
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    sqlx::query(
        "SELECT bucket FROM aegaeon.runtime_security_budgets WHERE namespace=$1 FOR UPDATE",
    )
    .bind(&namespace)
    .fetch_all(&mut *blocker)
    .await?;
    let before = count(admin, environment).await?;
    let wait_for_lock = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%consume_runtime_security_budget%')",
            )
            .bind(blocker_pid)
            .fetch_one(admin)
            .await?;
            if waiting {
                return Ok::<(), sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    // Dropping the pending charge here cancels it while we still hold the row.
    let observed = tokio::select! {
        biased;
        _ = consume(pool, key, request(environment, address)) => false,
        result = tokio::time::timeout(Duration::from_secs(5), wait_for_lock) => {
            result??;
            true
        }
    };
    blocker.rollback().await?;
    assert!(
        observed,
        "actual supplier lock wait must be observed before cancellation"
    );
    // Await cleanup through a subsequent real query; admitted cleanup retains
    // its owner and runtime.close also drains it before the next restart.
    assert_eq!(count(admin, environment).await?, before);
    assert!(consume(pool, key, request(environment, address)).await?);
    assert_eq!(count(admin, environment).await?, before + 3);
    Ok(())
}

async fn account_cases(
    pool: &PgPool,
    admin: &PgPool,
    environment: Uuid,
    key: &BudgetKey,
) -> TestResult {
    use crate::local_credentials::{authenticate_local_user, hash_password};
    let user = Uuid::new_v4();
    let password = Zeroizing::new(Uuid::new_v4().to_string());
    let hash = Zeroizing::new(hash_password(&password)?);
    let issuer: String =
        sqlx::query_scalar("SELECT issuer_url FROM aegaeon.environments WHERE id=$1")
            .bind(environment)
            .fetch_one(admin)
            .await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(environment)
    .bind(user.to_string())
    .execute(admin)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(hash.as_str()).execute(admin).await?;
    let account = authenticate_local_user(pool, &issuer, &user.to_string(), &password)
        .await?
        .ok_or("account login")?
        .authority;
    for _ in 0..3 {
        let mut attempt = request(environment, "delivery@example.test");
        attempt.stage = Stage::Delivery;
        attempt.account = Some(&account);
        assert!(consume(pool, key, attempt).await?);
    }
    let before = count(admin, environment).await?;
    let mut attempt = request(environment, "delivery@example.test");
    attempt.stage = Stage::Delivery;
    attempt.account = Some(&account);
    assert!(!consume(pool, key, attempt).await?);
    assert_eq!(before, count(admin, environment).await?);
    sqlx::query(
        "UPDATE aegaeon.end_user_password_credentials SET security_revision=security_revision+1,status='REVOKED' WHERE end_user_id=$1",
    )
    .bind(user)
    .execute(admin)
    .await?;
    let mut attempt = request(environment, "delivery@example.test");
    attempt.stage = Stage::Verification;
    attempt.account = Some(&account);
    assert!(consume(pool, key, attempt).await.is_err());
    assert_eq!(before, count(admin, environment).await?);
    Ok(())
}
