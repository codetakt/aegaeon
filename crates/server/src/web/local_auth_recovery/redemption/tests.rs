use super::*;
use crate::web::test_support::{setup_test_environment, test_app_state, test_pg_pool, TestResult};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_recovery_checks_the_token_before_and_after_hashing() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("isolated PostgreSQL is required")?;
    let env = setup_test_environment(&pool).await?;
    let state = test_app_state(pool.clone(), &env).await?;
    let user = Uuid::new_v4();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env.environment_id)
    .bind(user.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,'initial-fixture-hash','ACTIVE')",
    )
    .bind(user)
    .execute(&mut *tx)
    .await?;
    let reset = RecoveryTokenPurpose::PasswordReset;
    let issued =
        local_credentials::issue_recovery_token(&mut tx, user, reset, 300, None, None).await?;
    tx.commit().await?;

    for (token, purpose) in [
        ("unissued", reset),
        (issued.token.as_str(), RecoveryTokenPurpose::Activation),
    ] {
        let outcome = redeem(
            &state,
            purpose,
            token,
            "unused-token",
            Presentation::DEFAULT,
            || Err("ineligible token reached the password worker".to_owned()),
        )
        .await
        .map_err(|response| format!("unexpected HTTP {}", response.status()))?;
        assert!(outcome.is_none());
    }

    let (hash_started, started) = tokio::sync::oneshot::channel();
    let (finish, revoked) = std::sync::mpsc::channel();
    let attempt = redeem(
        &state,
        reset,
        &issued.token,
        "revoked-during-hash",
        Presentation::DEFAULT,
        move || {
            hash_started.send(()).map_err(|()| "lost test observer")?;
            revoked
                .recv_timeout(Duration::from_secs(10))
                .map_err(|error| error.to_string())?;
            local_credentials::hash_password(&Uuid::new_v4().to_string())
        },
    );
    let revoke = async {
        started.await?;
        let mut tx = pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '3s'")
            .execute(&mut *tx)
            .await?;
        let record = local_credentials::revoke_recovery_token(
            &mut tx,
            Uuid::parse_str(&issued.id)?,
            user,
            None,
        )
        .await?;
        assert!(record.is_some());
        tx.commit().await?;
        finish.send(())?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (result, revocation) = tokio::join!(attempt, revoke);
    revocation?;
    assert!(result
        .map_err(|response| format!("unexpected HTTP {}", response.status()))?
        .is_none());
    let unchanged_hash: String = sqlx::query_scalar(
        "SELECT password_hash FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1 AND status='ACTIVE'",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(unchanged_hash, "initial-fixture-hash");
    Ok(())
}
