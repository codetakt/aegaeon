use super::*;
use crate::local_credentials::{authenticate_local_user, hash_password};
use crate::web::test_support::{setup_test_environment, test_pg_pool, TestResult};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with current schema and restricted runtime role"]
async fn pg_fresh_password_recheck_keeps_exact_subject_and_rejects_stale_evidence() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let result = exercise(&pool).await;
    pool.close().await;
    result
}

async fn exercise(pool: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    let user = Uuid::new_v4();
    let subject = format!("Subject+{user}@example.test");
    let identifier = format!("login-{user}@example.test");
    let password = Zeroizing::new(Uuid::new_v4().to_string());
    let hash = Zeroizing::new(hash_password(&password)?);
    sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,email,status) VALUES($1,$2,$3,$4,'ACTIVE')")
        .bind(user).bind(env.environment_id).bind(&subject).bind(&identifier).execute(pool).await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(hash.as_str()).execute(pool).await?;
    let authority = authenticate_local_user(pool, &env.issuer_url, &identifier, &password)
        .await?
        .ok_or("initial password authentication")?
        .authority;
    // The recheck uses the captured identity, not email-style login resolution.
    assert!(
        authenticate_local_user(pool, &env.issuer_url, &subject, &password)
            .await?
            .is_none()
    );
    let other_password = Zeroizing::new(Uuid::new_v4().simple().to_string());
    assert!(
        FreshLocalAuthentication::verify(pool, &authority, &other_password)
            .await?
            .is_none()
    );
    let fresh = FreshLocalAuthentication::verify(pool, &authority, &password)
        .await?
        .ok_or("exact-subject recheck")?;
    assert!(!format!("{fresh:?}").contains(&subject));
    let mut held = pool.begin().await?;
    assert!(fresh.current_on(&mut held).await?);
    // A reset cannot cross a publication transaction holding this dependency.
    let mut reset = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='100ms'")
        .execute(&mut *reset)
        .await?;
    let blocked = sqlx::query(
        "UPDATE aegaeon.end_user_password_credentials SET security_revision=security_revision+1,status='REVOKED' WHERE end_user_id=$1",
    )
    .bind(user)
    .execute(&mut *reset)
    .await;
    assert!(
        matches!(blocked, Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("55P03"))
    );
    reset.rollback().await?;
    held.rollback().await?;

    let mut expired = FreshLocalAuthentication::verify(pool, &authority, &password)
        .await?
        .ok_or("fresh verification")?;
    expired.started = Instant::now() - LIFETIME;
    let mut tx = pool.begin().await?;
    assert!(!expired.current_on(&mut tx).await?);
    tx.rollback().await?;
    let replacement = Zeroizing::new(hash_password(&Uuid::new_v4().to_string())?);
    sqlx::query(
        "UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1",
    )
    .bind(user)
    .bind(replacement.as_str())
    .execute(pool)
    .await?;
    let mut tx = pool.begin().await?;
    assert!(!fresh.current_on(&mut tx).await?);
    tx.rollback().await?;
    // Restoring the exact original hash does not restore captured provenance.
    sqlx::query(
        "UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1",
    )
    .bind(user)
    .bind(hash.as_str())
    .execute(pool)
    .await?;
    assert!(
        FreshLocalAuthentication::verify(pool, &authority, &password)
            .await?
            .is_none()
    );
    let authority = authenticate_local_user(pool, &env.issuer_url, &identifier, &password)
        .await?
        .ok_or("restored ordinary authentication")?
        .authority;
    let fresh = FreshLocalAuthentication::verify(pool, &authority, &password)
        .await?
        .ok_or("current recheck")?;
    sqlx::query("UPDATE aegaeon.end_users SET status='SUSPENDED' WHERE id=$1")
        .bind(user)
        .execute(pool)
        .await?;
    let mut tx = pool.begin().await?;
    assert!(!fresh.current_on(&mut tx).await?);
    tx.rollback().await?;
    assert!(
        FreshLocalAuthentication::verify(pool, &authority, &password)
            .await?
            .is_none()
    );
    Ok(())
}
