//! Synthetic verification facts exercise storage observations only. These tests
//! do not claim execution of an email proof or an enrollment/browser flow.
use super::*;
use crate::web::test_support::{
    setup_test_environment, test_admin_pool, test_pg_pool, TestEnvironment, TestResult,
};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with current schema and restricted runtime role"]
async fn pg_verified_contacts_use_exact_current_unique_eligible_identity() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let result = exercise(&pool, &admin).await;
    admin.close().await;
    pool.close().await;
    result
}

async fn exercise(pool: &PgPool, admin: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    let user = seed_user(pool, &env, "Case+Tag@example.test").await?;
    let subject = user.to_string();
    let purpose = Purpose::PasswordRecovery;
    assert!(for_subject(pool, &env.issuer_url, &subject, purpose)
        .await?
        .is_none());
    assert!(
        find_unique(pool, &env.issuer_url, "Case+Tag@example.test", purpose)
            .await?
            .is_none()
    );
    let first = seed(admin, &env, user, "Case+Tag@Example.TEST").await?;
    let observed = find_unique(pool, &env.issuer_url, "  case+TAG@EXAMPLE.TEST  ", purpose)
        .await?
        .ok_or("exact verified contact")?;
    assert_eq!(
        (observed.id, observed.end_user_id, observed.revision),
        (first, user, 1)
    );
    assert_eq!(observed.address(), "Case+Tag@Example.TEST");
    assert!(!format!("{observed:?}").contains(observed.address()));
    for address in ["Case@example.test", "case+other@example.test"] {
        assert!(find_unique(pool, &env.issuer_url, address, purpose)
            .await?
            .is_none());
    }
    assert!(for_subject(
        pool,
        &(env.issuer_url.clone() + "/foreign"),
        &subject,
        purpose
    )
    .await?
    .is_none());
    let other_env = setup_test_environment(pool).await?;
    assert!(
        find_unique(pool, &other_env.issuer_url, observed.address(), purpose)
            .await?
            .is_none()
    );
    let duplicate = seed_user(pool, &env, "other@example.test").await?;
    let error = seed(admin, &env, duplicate, "CASE+tag@example.TEST")
        .await
        .unwrap_err();
    let database_error = error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .ok_or("database uniqueness error expected")?;
    assert_eq!(
        database_error.constraint(),
        Some("verified_contacts_comparison_key")
    );
    // A legacy login can predate verified ownership, including a suspended account.
    sqlx::query("UPDATE aegaeon.end_users SET email=$2,status='SUSPENDED' WHERE id=$1")
        .bind(duplicate)
        .bind("\u{a0}case+tag@example.test\t")
        .execute(admin)
        .await?;
    assert!(
        find_unique(pool, &env.issuer_url, observed.address(), purpose)
            .await?
            .is_none()
    );
    // An explicit subject does not adopt the other owner of an ambiguous email.
    assert_eq!(
        for_subject(pool, &env.issuer_url, &subject, purpose)
            .await?
            .ok_or("subject contact")?
            .id,
        first
    );
    sqlx::query("UPDATE aegaeon.end_users SET email=NULL WHERE id=$1")
        .bind(duplicate)
        .execute(admin)
        .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,email_verified,verified_delivery_address) VALUES($1,true,$2)")
        .bind(duplicate).bind("CASE+tag@Example.test").execute(admin).await?;
    assert!(
        find_unique(pool, &env.issuer_url, observed.address(), purpose)
            .await?
            .is_none()
    );
    sqlx::query("UPDATE aegaeon.end_user_profiles SET email_verified=false,verified_delivery_address=NULL WHERE end_user_id=$1")
        .bind(duplicate).execute(admin).await?;
    assert!(
        find_unique(pool, &env.issuer_url, observed.address(), purpose)
            .await?
            .is_some()
    );
    sqlx::query("UPDATE aegaeon.verified_contacts SET recovery_eligible=false WHERE id=$1")
        .bind(first)
        .execute(admin)
        .await?;
    assert!(for_subject(pool, &env.issuer_url, &subject, purpose)
        .await?
        .is_none());
    assert!(for_subject(
        pool,
        &env.issuer_url,
        &subject,
        Purpose::SecurityNotification
    )
    .await?
    .is_some());
    sqlx::query("UPDATE aegaeon.verified_contact_states SET revision=2 WHERE end_user_id=$1")
        .bind(user)
        .execute(admin)
        .await?;
    assert!(for_subject(
        pool,
        &env.issuer_url,
        &subject,
        Purpose::SecurityNotification
    )
    .await?
    .is_none());
    sqlx::query("UPDATE aegaeon.verified_contact_states SET revision=1 WHERE end_user_id=$1")
        .bind(user)
        .execute(admin)
        .await?;
    sqlx::query("UPDATE aegaeon.end_users SET status='SUSPENDED' WHERE id=$1")
        .bind(user)
        .execute(pool)
        .await?;
    assert!(for_subject(
        pool,
        &env.issuer_url,
        &subject,
        Purpose::SecurityNotification
    )
    .await?
    .is_none());
    Ok(())
}

async fn seed_user(pool: &PgPool, env: &TestEnvironment, email: &str) -> TestResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,email,status) VALUES($1,$2,$3,$4,'ACTIVE')")
        .bind(id).bind(env.environment_id).bind(id.to_string()).bind(email.to_ascii_lowercase()).execute(pool).await?;
    Ok(id)
}

async fn seed(
    admin: &PgPool,
    env: &TestEnvironment,
    user: Uuid,
    address: &str,
) -> TestResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO aegaeon.verified_contact_states(environment_id,end_user_id,issuer,subject,revision) VALUES($1,$2,$3,$4,1)")
        .bind(env.environment_id).bind(user).bind(&env.issuer_url).bind(user.to_string()).execute(admin).await?;
    sqlx::query("INSERT INTO aegaeon.verified_contacts(id,environment_id,end_user_id,contact_revision,address,proof_id,proof_purpose,verified_at,configuration_version_id,deployment_id,runtime_generation,recovery_eligible,notification_eligible) VALUES($1,$2,$3,1,$4,$5,'registration',100,$6,$7,$8,true,true)")
        .bind(id).bind(env.environment_id).bind(user).bind(address).bind(Uuid::new_v4())
        .bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(admin).await?;
    Ok(id)
}
