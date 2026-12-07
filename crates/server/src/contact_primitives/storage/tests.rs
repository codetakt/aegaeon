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

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with current schema and restricted runtime role"]
async fn pg_invitation_contact_uses_current_address_bound_proof() -> TestResult {
    use crate::organizations::invitations::contact::{current_address, Revision};
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let env = setup_test_environment(&pool).await?;
    let user = seed_user(&pool, &env, "login@example.test").await?;
    let subject = user.to_string();
    let read = async |issuer: &str| -> TestResult<Option<(String, Revision)>> {
        let mut tx = pool.begin().await?;
        let result = current_address(&mut tx, env.environment_id, user, &subject, issuer).await?;
        tx.commit().await?;
        Ok(result)
    };
    let issuer = env.issuer_url.as_str();
    sqlx::query(
        "INSERT INTO aegaeon.end_user_profiles(end_user_id,email_verified) VALUES($1,true)",
    )
    .bind(user)
    .execute(&admin)
    .await?;
    assert_eq!(read(issuer).await?, None);
    sqlx::query("UPDATE aegaeon.end_user_profiles SET verified_delivery_address='legacy@example.test' WHERE end_user_id=$1")
        .bind(user).execute(&admin).await?;
    assert!(
        matches!(read(issuer).await?, Some((address, Revision::Profile(_))) if address == "legacy@example.test")
    );
    sqlx::query("DELETE FROM aegaeon.end_user_profiles WHERE end_user_id=$1")
        .bind(user)
        .execute(&admin)
        .await?;
    let id = seed(&admin, &env, user, "Current@Example.test").await?;
    let expected = Some((
        "Current@Example.test".to_owned(),
        Revision::Contact { id, revision: 1 },
    ));
    assert_eq!(read(issuer).await?, expected);
    assert_eq!(read("https://other.example.test").await?, None);
    sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,verified_delivery_address) VALUES($1,'legacy@example.test')").bind(user).execute(&admin).await?;
    assert_eq!(read(issuer).await?, expected);
    sqlx::query("UPDATE aegaeon.verified_contacts SET revoked_at=101 WHERE id=$1")
        .bind(id)
        .execute(&admin)
        .await?;
    assert_eq!(read(issuer).await?, None);
    sqlx::query("UPDATE aegaeon.verified_contact_states SET revision=2 WHERE end_user_id=$1")
        .bind(user)
        .execute(&admin)
        .await?;
    assert_eq!(read(issuer).await?, None);
    admin.close().await;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with the restricted runtime role"]
async fn pg_invitation_contact_check_serializes_with_withdrawal_in_both_orders() -> TestResult {
    use crate::organizations::invitations::contact::{current_address, Revision};
    use std::time::Duration;

    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let mut observer =
        <sqlx::PgConnection as sqlx::Connection>::connect_with(admin.connect_options().as_ref())
            .await?;
    let env = setup_test_environment(&pool).await?;
    for (address, withdrawal_first) in
        [("first@example.test", true), ("second@example.test", false)]
    {
        let user = seed_user(&pool, &env, address).await?;
        let subject = user.to_string();
        let id = seed(&admin, &env, user, address).await?;
        let mut reader = pool.begin().await?;
        let mut writer = admin.begin().await?;
        let reader_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *reader)
            .await?;
        let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *writer)
            .await?;
        let mut wait_for_lock = async |waiter: i32, blocker: i32| -> TestResult {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !sqlx::query_scalar::<_, bool>("SELECT $1=ANY(pg_blocking_pids($2))")
                    .bind(blocker)
                    .bind(waiter)
                    .fetch_one(&mut observer)
                    .await?
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Ok::<_, sqlx::Error>(())
            })
            .await??;
            Ok(())
        };
        let check = current_address(
            &mut reader,
            env.environment_id,
            user,
            &subject,
            &env.issuer_url,
        );
        let withdraw = sqlx::query("UPDATE aegaeon.verified_contacts SET revoked_at=101 WHERE id=$1 AND revoked_at IS NULL")
            .bind(id).execute(&mut *writer);
        if withdrawal_first {
            assert_eq!(withdraw.await?.rows_affected(), 1);
            let mut check = Box::pin(check);
            tokio::select! {
                _ = &mut check => return Err("address check completed before withdrawal committed".into()),
                result = wait_for_lock(reader_pid, writer_pid) => result?,
            }
            writer.commit().await?;
            assert_eq!(check.await?, None);
            reader.commit().await?;
        } else {
            assert_eq!(
                check.await?,
                Some((address.to_owned(), Revision::Contact { id, revision: 1 }))
            );
            let mut withdraw = Box::pin(withdraw);
            tokio::select! {
                _ = &mut withdraw => return Err("withdrawal completed before the address check committed".into()),
                result = wait_for_lock(writer_pid, reader_pid) => result?,
            }
            reader.commit().await?;
            assert_eq!(withdraw.await?.rows_affected(), 1);
            writer.commit().await?;
        }
    }
    admin.close().await;
    pool.close().await;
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
