//! Synthetic contact facts exercise notification eligibility and database roles;
//! they do not establish delivery or a management step-up ceremony.
use super::*;

async fn management_pool(first: &AccountFactors) -> anyhow::Result<PgPool> {
    let options: sqlx::postgres::PgConnectOptions =
        std::env::var("AEGAEON_MANAGEMENT_DATABASE_URL")?.parse()?;
    let db = first
        .pool
        .connect_options()
        .get_database()
        .ok_or_else(|| anyhow::anyhow!("child database"))?
        .to_owned();
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(LIMIT)
        .connect_lazy_with(options.database(&db)))
}

async fn contact_state(
    admin: &PgPool,
    first: &AccountFactors,
    revision: i64,
    binding: u8,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO aegaeon.verified_contact_states(environment_id,end_user_id,issuer,subject,revision)
        SELECT u.environment_id,u.id,CASE WHEN $4=1 THEN e.issuer_url||'/other' ELSE e.issuer_url END,
               CASE WHEN $4=2 THEN u.subject||'-other' ELSE u.subject END,$3
        FROM aegaeon.end_users u JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
        WHERE u.environment_id=$1 AND u.id=$2")
        .bind(first.environment).bind(first.user).bind(revision).bind(i32::from(binding)).execute(admin).await?;
    Ok(())
}

async fn contact(
    admin: &PgPool,
    first: &AccountFactors,
    eligible: bool,
    revoked: bool,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO aegaeon.verified_contacts
        (id,environment_id,end_user_id,contact_revision,address,proof_id,proof_purpose,verified_at,
         configuration_version_id,deployment_id,runtime_generation,recovery_eligible,notification_eligible,revoked_at)
        VALUES ($1,$2,$3,1,'Current@example.test',$4,'registration',100,$5,$6,$7,true,$8,$9)")
        .bind(Uuid::new_v4()).bind(first.environment).bind(first.user).bind(Uuid::new_v4())
        .bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(eligible)
        .bind(revoked.then_some(101_i64)).execute(admin).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_notification_contact_precedence() -> anyhow::Result<()> {
    // state revision, binding mismatch, notification eligibility, revoked,
    // profile email_verified, actual usable notification contact.
    for (revision, binding, eligible, revoked, email_verified, usable) in [
        (None, 0, false, false, false, true),
        (Some(0), 0, false, false, false, true),
        (Some(1), 0, true, false, false, true),
        (Some(1), 0, false, false, true, false),
        (Some(1), 0, true, true, true, false),
        (Some(2), 0, true, false, true, false),
        (Some(0), 1, false, false, true, false),
        (Some(0), 2, false, false, true, false),
    ] {
        in_database(async |admin, first, _| {
            sqlx::query("UPDATE aegaeon.end_users SET email='mixedcase@example.test' WHERE id=$1")
                .bind(first.user).execute(admin).await?;
            sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,email_verified,verified_delivery_address)
                VALUES($1,$2,'MixedCase@example.test')")
                .bind(first.user).bind(email_verified).execute(admin).await?;
            if let Some(revision) = revision {
                contact_state(admin, first, revision, binding).await?;
                if revision > 0 { contact(admin, first, eligible, revoked).await?; }
            }
            let session = first.request_recovery(3000, n(900), Quota::Unauthenticated(n(1)), None).await?;
            let result = first.notification_not_applicable(session, 3001).await;
            if usable {
                assert_eq!(result, Err(FactorError::Invalid));
                // Independently exercise approval's recheck, even if a prior
                // observation recorded absence before a contact became usable.
                sqlx::query("UPDATE aegaeon.end_user_recovery_requests SET notification_state='not_applicable' WHERE request_id=$1")
                    .bind(session.request_id).execute(admin).await?;
            } else { result?; }
            let pool = management_pool(first).await?;
            let result = async {
                let managed = AccountFactors::recovery_account(pool.clone(), first.environment, session.request_id).await?;
                let approved = managed.approve(session.request_id, FactorKind::Totp, 3002, n(60), approval()).await;
                if usable { assert_eq!(approved, Err(FactorError::Invalid)); } else { approved?; }
                Ok::<_, anyhow::Error>(())
            }.await;
            close_pool(&pool, LIMIT).await?;
            result
        }).await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_notification_rechecks_new_contact_and_management_revoke(
) -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let factor = enroll(first, 100, 3, None).await?;
        let session = first.request_recovery(3000, n(900), Quota::Unauthenticated(n(1)), None).await?;
        first.notification_not_applicable(session, 3001).await?;
        contact_state(admin, first, 1, 0).await?;
        contact(admin, first, true, false).await?;
        let pool = management_pool(first).await?;
        let result = async {
            let managed = AccountFactors::recovery_account(pool.clone(), first.environment, session.request_id).await?;
            assert_eq!(managed.approve(session.request_id, FactorKind::Totp, 3002, n(60), approval()).await,
                Err(FactorError::Invalid));
            managed.revoke(FactorKind::Totp, factor, 3002).await?;
            let actual: (i64, Option<i64>) = sqlx::query_as("SELECT security_revision,revoked_at FROM aegaeon.end_user_totp_factors WHERE id=$1")
                .bind(factor.id).fetch_one(admin).await?;
            assert_eq!(actual, (factor.revision + 1, Some(3002)));
            assert_eq!(replay(admin).await?, (100, 0, None));
            Ok::<_, anyhow::Error>(())
        }.await;
        close_pool(&pool, LIMIT).await?;
        result
    }).await
}
