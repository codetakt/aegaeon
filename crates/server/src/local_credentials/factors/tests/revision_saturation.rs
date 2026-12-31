use super::*;
use crate::local_credentials::{
    issue_recovery_token, redeem_recovery_token, revoke_password_credential, RecoveryTokenPurpose,
};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_revision_saturation() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let original = enroll(first, 100, 3, None).await?;
        sqlx::query("UPDATE aegaeon.end_user_totp_factors SET security_revision=$1 WHERE id=$2")
            .bind(i64::MAX)
            .bind(original.id)
            .execute(admin)
            .await?;
        let rotated = enroll(first, 101, 4, None).await?;
        assert_ne!(original.id, rotated.id);
        let retired: (i64, Option<i64>) = sqlx::query_as(
            "SELECT security_revision,revoked_at FROM aegaeon.end_user_totp_factors WHERE id=$1",
        )
        .bind(original.id)
        .fetch_one(admin)
        .await?;
        assert_eq!(retired, (i64::MAX, Some(3030)));
        assert_eq!(replay(admin).await?, (101, 0, None));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_password_revision_saturation() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let id: Uuid = sqlx::query_scalar("INSERT INTO aegaeon.end_user_password_credentials
            (end_user_id,password_hash,status,security_revision) VALUES($1,'synthetic-old','ACTIVE',$2) RETURNING id")
            .bind(first.user).bind(i64::MAX).fetch_one(&first.pool).await?;
        let issuer: String = sqlx::query_scalar("SELECT issuer_url FROM aegaeon.active_runtime_environments WHERE environment_id=$1")
            .bind(first.environment).fetch_one(admin).await?;
        let mut tx = first.pool.begin().await?;
        let token = issue_recovery_token(&mut tx, first.user, RecoveryTokenPurpose::PasswordReset, 900, None, None).await?;
        tx.commit().await?;
        assert!(redeem_recovery_token(&first.pool, &issuer, &token.token, RecoveryTokenPurpose::PasswordReset,
            "synthetic-replacement", "saturation-regression").await?.is_some());
        let (new_id, revision): (Uuid, i64) = sqlx::query_as("SELECT id,security_revision FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1")
            .bind(first.user).fetch_one(admin).await?;
        assert_ne!(id, new_id);
        assert_eq!(revision, i64::MAX);
        assert!(sqlx::query("UPDATE aegaeon.end_user_password_credentials SET password_hash='without-id-rotation' WHERE end_user_id=$1")
            .bind(first.user).execute(&first.pool).await.is_err());
        let mut tx = first.pool.begin().await?;
        assert!(revoke_password_credential(&mut tx, first.user, None).await?.is_some());
        tx.commit().await?;
        let actual: (String, i64) = sqlx::query_as("SELECT status::text,security_revision FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1")
            .bind(first.user).fetch_one(admin).await?;
        assert_eq!(actual, ("REVOKED".to_owned(), i64::MAX));
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_password_activation_claims_only_real_incarnations() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let issuer: String = sqlx::query_scalar(
            "SELECT issuer_url FROM aegaeon.active_runtime_environments WHERE environment_id=$1",
        )
        .bind(first.environment)
        .fetch_one(admin)
        .await?;
        let mut prior_id = None;
        for (index, replacement_hash) in [
            "synthetic-activation-first",
            "synthetic-activation-replacement",
            "synthetic-activation-after-revocation",
        ]
        .into_iter()
        .enumerate()
        {
            if index == 2 {
                let mut tx = first.pool.begin().await?;
                assert!(revoke_password_credential(&mut tx, first.user, None).await?.is_some());
                tx.commit().await?;
            }
            // Activation is valid only for INVITED users, including a retained
            // password row that must be replaced rather than speculatively inserted.
            sqlx::query("UPDATE aegaeon.end_users SET status='INVITED' WHERE id=$1")
                .bind(first.user)
                .execute(&first.pool)
                .await?;
            let mut tx = first.pool.begin().await?;
            let token = issue_recovery_token(
                &mut tx, first.user, RecoveryTokenPurpose::Activation, 900, None, None,
            ).await?;
            tx.commit().await?;
            let redeemed = redeem_recovery_token(
                &first.pool, &issuer, &token.token, RecoveryTokenPurpose::Activation,
                replacement_hash, "activation-incarnation-regression",
            ).await?;
            assert!(redeemed.is_some());
            let current: (Uuid, String, String, i64) = sqlx::query_as(
                "SELECT id,status::text,password_hash,security_revision
                 FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1",
            )
            .bind(first.user).fetch_one(admin).await?;
            assert_eq!(current.1, "ACTIVE");
            assert_eq!(current.2, replacement_hash);
            assert_eq!(current.3, if index == 2 { 4 } else { index as i64 + 1 });
            if let Some(previous) = prior_id {
                assert_ne!(previous, current.0);
                let retired: bool = sqlx::query_scalar(
                    "SELECT retired_at IS NOT NULL FROM aegaeon.end_user_retired_factor_ids WHERE factor_id=$1",
                ).bind(previous).fetch_one(admin).await?;
                assert!(retired);
            }
            let ledger: (i64, i64, i64) = sqlx::query_as(
                "SELECT count(*),count(*) FILTER (WHERE retired_at IS NULL),
                    count(*) FILTER (WHERE retired_at IS NULL AND factor_id <> $2)
                 FROM aegaeon.end_user_retired_factor_ids WHERE end_user_id=$1",
            )
            .bind(first.user).bind(current.0).fetch_one(admin).await?;
            assert_eq!(ledger, (index as i64 + 1, 1, 0));
            prior_id = Some(current.0);
        }
        Ok(())
    }).await
}
