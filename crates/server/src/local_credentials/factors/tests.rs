use super::*;
use crate::test_utils::postgres_cleanup::{close_pool, finish_database};
use sqlx::postgres::PgPoolOptions;
use std::num::NonZeroU32;
use zeroize::Zeroizing;
const LIMIT: Duration = Duration::from_secs(5);

pub(crate) async fn in_database(
    action: impl AsyncFnOnce(&PgPool, &AccountFactors, &AccountFactors) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("AEGAEON_TEST_ADMIN_DATABASE_URL")?)
        .await?;
    let db = format!("initialization_factors_{}", Uuid::new_v4().simple());
    crate::web::test_support::prepare_child_database(&db).await?;
    let options: sqlx::postgres::PgConnectOptions =
        std::env::var("AEGAEON_DATABASE_URL")?.parse()?;
    let runtime = || {
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(LIMIT)
            .connect_lazy_with(options.clone().database(&db))
    };
    let primary = runtime();
    let replica = runtime();
    // Only the observer can inject failures, age rows and inspect both waiters.
    let observer = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(LIMIT)
        .connect_lazy_with(admin.connect_options().as_ref().clone().database(&db));
    let result = async {
        let env = crate::web::test_support::setup_test_environment(&primary).await?;
        let user: Uuid = sqlx::query_scalar(
            "INSERT INTO aegaeon.end_users (environment_id,subject,status)
            VALUES ($1,$2,'ACTIVE') RETURNING id",
        )
        .bind(env.environment_id)
        .bind(format!("webauthn-{}", Uuid::new_v4()))
        .fetch_one(&primary)
        .await?;

        let first = AccountFactors::new(primary.clone(), env.environment_id, user);
        let second = AccountFactors::new(replica.clone(), env.environment_id, user);
        action(&observer, &first, &second).await
    }
    .await;
    let closed = tokio::join!(close_pool(&primary, LIMIT), close_pool(&replica, LIMIT));
    let cleaned = finish_database(&admin, &observer, &db, LIMIT).await;
    if closed.0.is_err() || closed.1.is_err() || cleaned.is_err() {
        anyhow::bail!("cleanup {closed:?} {cleaned:?}, test {result:?}");
    }
    result
}

fn approval() -> RecoveryApproval {
    RecoveryApproval {
        administrator_id: Uuid::new_v4(),
        evidence_id: Uuid::new_v4(),
    }
}

fn n(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn test_policy() -> TotpPolicy<'static> {
    TotpPolicy {
        wrapping_keys: WrappingKeys {
            active: WrappingKey {
                id: Uuid::from_u128(1),
                key: &[1; 32],
            },
            previous: &[],
        },
        compatibility: Default::default(),
        skew_steps: 1,
        max_failures: n(3),
        lockout_seconds: n(120),
    }
}

fn code(seed: u8, step: u64) -> String {
    let tag = aegaeon_crypto::mac::TotpKey::new(&[seed; 32])
        .unwrap()
        .tag(step);
    let value = aegaeon_pure::local_auth::totp::truncate_six(&tag).unwrap();
    format!("{value:06}")
}

fn attempt<'a>(step: i64, digits: &'a str, policy: &'a TotpPolicy<'a>) -> TotpAttempt<'a> {
    TotpAttempt {
        now: step * 30,
        code: digits.as_bytes(),
        policy,
    }
}

async fn enroll(
    store: &AccountFactors,
    step: i64,
    seed: u8,
    permit: Option<EnrollmentPermit>,
) -> Result<Incarnation, FactorError> {
    store
        .enroll_totp(
            attempt(step, &code(seed, step.try_into().unwrap()), &test_policy()),
            SeedAlgorithm::Sha256,
            Zeroizing::new(vec![seed; 32]),
            permit,
        )
        .await
}

async fn replay(admin: &PgPool) -> sqlx::Result<(i64, i32, Option<i64>)> {
    sqlx::query_as("SELECT last_accepted_step,consecutive_failures,locked_until FROM aegaeon.end_user_totp_replay_state").fetch_one(admin).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_totp() -> anyhow::Result<()> {
    in_database(exercise_totp).await
}

async fn exercise_totp(
    admin: &PgPool,
    first: &AccountFactors,
    peer: &AccountFactors,
) -> anyhow::Result<()> {
    let policy = test_policy();
    let original = enroll(first, 100, 3, None).await?;
    assert_eq!(replay(admin).await?, (100, 0, None));
    assert_eq!(enroll(peer, 100, 4, None).await, Err(FactorError::Invalid));
    let digits = code(3, 101);
    let wrong = TotpPolicy {
        wrapping_keys: WrappingKeys {
            active: WrappingKey {
                id: Uuid::from_u128(1),
                key: &[8; 32],
            },
            previous: &[],
        },
        ..test_policy()
    };
    assert_eq!(
        peer.verify_totp(attempt(101, &digits, &wrong)).await,
        Err(FactorError::Invalid)
    );
    assert_eq!(replay(admin).await?, (100, 1, None));
    let (a, b) = tokio::join!(
        first.verify_totp(attempt(101, &digits, &policy)),
        peer.verify_totp(attempt(101, &digits, &policy))
    );
    assert!(
        matches!((a,b),(Ok(v),Err(FactorError::Invalid)) | (Err(FactorError::Invalid),Ok(v)) if v==original)
    );
    assert_eq!(replay(admin).await?, (101, 1, None));
    let rotated = enroll(peer, 102, 4, None).await?;
    assert_ne!(original.id, rotated.id);
    assert_eq!(replay(admin).await?, (102, 1, None));
    for step in [100, 102] {
        assert_eq!(
            first
                .verify_totp(attempt(step, &code(4, step.try_into()?), &policy))
                .await,
            Err(FactorError::Invalid)
        );
    }
    let locked = (102, 3, Some(102 * 30 + 120));
    assert_eq!(replay(admin).await?, locked);
    assert_eq!(enroll(first, 103, 7, None).await, Err(FactorError::Invalid));
    peer.revoke(FactorKind::Totp, rotated, 103 * 30).await?;
    assert_eq!(replay(admin).await?, locked);
    sqlx::query("DELETE FROM aegaeon.end_user_totp_factors")
        .execute(admin)
        .await?;
    assert_eq!(enroll(first, 104, 7, None).await, Err(FactorError::Invalid));
    assert_eq!(replay(admin).await?, locked);
    assert!(
        sqlx::query("UPDATE aegaeon.end_user_totp_replay_state SET last_accepted_step=1")
            .execute(admin)
            .await
            .is_err()
    );
    let latest = enroll(peer, 106, 7, None).await?;
    assert_eq!(replay(admin).await?, (106, 3, locked.2));
    assert_eq!(
        first
            .verify_totp(attempt(107, &code(7, 107), &policy))
            .await?,
        latest
    );
    assert_eq!(replay(admin).await?, (107, 0, None));
    Ok(())
}

async fn identity(admin: &PgPool, id: Uuid) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as("SELECT organization_identity_revision,organization_reauthentication_after FROM aegaeon.end_users WHERE id=$1").bind(id).fetch_one(admin).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_recovery() -> anyhow::Result<()> {
    in_database(exercise_recovery).await
}

async fn exercise_recovery(
    admin: &PgPool,
    first: &AccountFactors,
    peer: &AccountFactors,
) -> anyhow::Result<()> {
    let old = enroll(peer, 100, 5, None).await?;
    let before = identity(admin, first.user).await?;
    let code = first.issue_code().await?;
    let spare = first.issue_code().await?;
    let salts: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT split_part(verifier,'$',5)) FROM aegaeon.end_user_recovery_codes",
    )
    .fetch_one(admin)
    .await?;
    assert_eq!(salts, 2);
    let ttl = n(900);
    let wrong = RecoveryCode {
        lookup_id: code.lookup_id,
        secret: spare.secret.clone(),
    };
    let copy = RecoveryCode {
        lookup_id: code.lookup_id,
        secret: code.secret.clone(),
    };
    let public = || Quota::Unauthenticated(n(2));
    assert!(matches!(
        first
            .request_recovery(3000, ttl, public(), Some(wrong))
            .await,
        Err(FactorError::Invalid)
    ));
    let (a, b) = tokio::join!(
        first.request_recovery(3000, ttl, public(), Some(code)),
        peer.request_recovery(3000, ttl, public(), Some(copy))
    );
    let session = match (a, b) {
        (Ok(a), Err(FactorError::Invalid)) | (Err(FactorError::Invalid), Ok(a)) => a,
        _ => anyhow::bail!("one recovery code must create exactly one request"),
    };
    first.request_recovery(3000, ttl, public(), None).await?;
    assert!(matches!(
        first.request_recovery(3000, ttl, public(), None).await,
        Err(FactorError::Invalid)
    ));
    let reserved = peer
        .request_recovery(3000, ttl, Quota::PasswordVerified(n(1)), None)
        .await?;
    assert!(matches!(
        first
            .request_recovery(3000, ttl, Quota::PasswordVerified(n(1)), None)
            .await,
        Err(FactorError::Invalid)
    ));
    let rows:(i64,i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER (WHERE password_verified),count(*) FILTER (WHERE recovery_code_verified) FROM aegaeon.end_user_recovery_requests").fetch_one(admin).await?;
    assert_eq!(rows, (3, 1, 1));
    let kind = FactorKind::Totp;
    assert!(matches!(
        first
            .approve(session.request_id, kind, 3001, ttl, approval())
            .await,
        Err(FactorError::Invalid)
    ));
    peer.notified(session, 3001).await?;
    peer.notified(reserved, 3001).await?;
    first
        .approve(session.request_id, kind, 3002, ttl, approval())
        .await?;
    let permit = first.enrollment_permit(session, kind, 3002).await?;
    assert_eq!(permit.expires_at, session.expires_at);
    peer.approve(reserved.request_id, kind, 3002, n(90), approval())
        .await?;
    let other = peer.enrollment_permit(reserved, kind, 3002).await?;
    assert_eq!(other.expires_at, 3092);
    let swapped = RecoverySession {
        session_id: reserved.session_id,
        ..session
    };
    for (step, bad) in [
        (
            101,
            EnrollmentPermit {
                session: swapped,
                ..permit
            },
        ),
        (
            101,
            EnrollmentPermit {
                kind: FactorKind::WebAuthn,
                ..permit
            },
        ),
        (
            101,
            EnrollmentPermit {
                expires_at: permit.expires_at + 1,
                ..permit
            },
        ),
        (130, permit),
    ] {
        assert_eq!(
            enroll(first, step, 8, Some(bad)).await,
            Err(FactorError::Invalid)
        );
    }
    // Force failure after the permit, lost factors, codes and user have
    // been updated. Even the accepted TOTP step must roll back.
    sqlx::query("ALTER TABLE aegaeon.end_user_totp_factors ADD CONSTRAINT refuse_new CHECK (revoked_at IS NOT NULL) NOT VALID").execute(admin).await?;
    assert_eq!(
        enroll(first, 101, 8, Some(permit)).await,
        Err(FactorError::Unavailable)
    );
    sqlx::query("ALTER TABLE aegaeon.end_user_totp_factors DROP CONSTRAINT refuse_new")
        .execute(admin)
        .await?;
    assert_eq!(identity(admin, first.user).await?, before);
    assert_eq!(replay(admin).await?, (100, 0, None));
    let (a, b) = tokio::join!(
        enroll(first, 101, 8, Some(permit)),
        enroll(peer, 101, 8, Some(permit))
    );
    assert!(
        matches!((a,b),(Ok(v),Err(FactorError::Invalid)) | (Err(FactorError::Invalid),Ok(v)) if v.id!=old.id)
    );
    assert_eq!(
        enroll(peer, 102, 9, Some(permit)).await,
        Err(FactorError::Invalid)
    );
    assert_eq!(
        enroll(peer, 102, 9, Some(other)).await,
        Err(FactorError::Invalid)
    );
    let after = identity(admin, first.user).await?;
    assert_eq!(after.0, before.0 + 1);
    assert!(after.1 >= 3030 && after.1 >= before.1);
    let spent:(i64,i64,i64,i64,i64)=sqlx::query_as("SELECT
          (SELECT count(*) FROM aegaeon.end_user_recovery_permits WHERE consumed_at=3030),
          (SELECT count(*) FROM aegaeon.end_user_recovery_requests WHERE closed_at=3030),
          (SELECT count(*) FROM aegaeon.end_user_recovery_codes WHERE redeemed_at=3000),
          (SELECT count(*) FROM aegaeon.end_user_recovery_codes WHERE revoked_at=3030),
          (SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE revoked_at=3030 AND security_revision=2)").fetch_one(admin).await?;
    assert_eq!(spent, (1, 3, 1, 1, 1));
    assert!(matches!(
        peer.request_recovery(3060, ttl, public(), Some(spare))
            .await,
        Err(FactorError::Invalid)
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_review_regressions() -> anyhow::Result<()> {
    in_database(review_regressions).await
}

async fn review_regressions(
    admin: &PgPool,
    first: &AccountFactors,
    peer: &AccountFactors,
) -> anyhow::Result<()> {
    let old = enroll(first, 100, 3, None).await?;
    for ttl in [899, 259201] {
        assert!(matches!(
            first
                .request_recovery(3000, n(ttl), Quota::Unauthenticated(n(4)), None)
                .await,
            Err(FactorError::Invalid)
        ));
    }
    let session = first
        .request_recovery(3000, n(900), Quota::Unauthenticated(n(4)), None)
        .await?;
    first.notification_not_applicable(session, 3000).await?;
    let actor = approval();
    sqlx::query(
        "ALTER TABLE aegaeon.audit_events_default ADD CONSTRAINT refuse_approval
        CHECK (event_type <> 'auth.local.factorRecovery.approved.v1') NOT VALID",
    )
    .execute(admin)
    .await?;
    assert!(matches!(
        first
            .approve(session.request_id, FactorKind::Totp, 3001, n(900), actor)
            .await,
        Err(FactorError::Unavailable)
    ));
    let permits: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.end_user_recovery_permits")
        .fetch_one(admin)
        .await?;
    assert_eq!(permits, 0);
    sqlx::query("ALTER TABLE aegaeon.audit_events_default DROP CONSTRAINT refuse_approval")
        .execute(admin)
        .await?;
    first
        .approve(session.request_id, FactorKind::Totp, 3001, n(900), actor)
        .await?;
    let permit = first
        .enrollment_permit(session, FactorKind::Totp, 3002)
        .await?;
    let before = replay(admin).await?;
    for bad in [
        EnrollmentPermit {
            kind: FactorKind::WebAuthn,
            ..permit
        },
        EnrollmentPermit {
            expires_at: 3000,
            ..permit
        },
        EnrollmentPermit {
            session: RecoverySession {
                request_id: Uuid::new_v4(),
                ..session
            },
            ..permit
        },
        EnrollmentPermit {
            session: RecoverySession {
                session_id: Uuid::new_v4(),
                ..session
            },
            ..permit
        },
    ] {
        let result = peer
            .enroll_totp(
                attempt(101, "bad", &test_policy()),
                SeedAlgorithm::Sha256,
                Zeroizing::new(vec![8; 32]),
                Some(bad),
            )
            .await;
        assert_eq!(result, Err(FactorError::Invalid));
        assert_eq!(replay(admin).await?, before);
    }
    let keys = WrappingKeys {
        active: WrappingKey {
            id: Uuid::from_u128(2),
            key: &[2; 32],
        },
        previous: &[WrappingKey {
            id: Uuid::from_u128(1),
            key: &[1; 32],
        }],
    };
    let policy = TotpPolicy {
        wrapping_keys: keys,
        ..test_policy()
    };
    assert_eq!(
        peer.verify_totp(attempt(101, &code(3, 101), &policy))
            .await?,
        old
    );
    let before = replay(admin).await?;
    let (a, b) = tokio::join!(first.rewrap_totp(keys), peer.rewrap_totp(keys));
    a?;
    b?;
    assert_eq!(replay(admin).await?, before);
    let row: (Uuid, i64, Uuid) = sqlx::query_as(
        "SELECT id,security_revision,wrapping_key_id FROM aegaeon.end_user_totp_factors",
    )
    .fetch_one(admin)
    .await?;
    assert_eq!(row, (old.id, old.revision, Uuid::from_u128(2)));
    assert!(sqlx::query(
        "UPDATE aegaeon.end_user_totp_factors SET wrapping_key_id=gen_random_uuid()"
    )
    .execute(admin)
    .await
    .is_err());
    let new_only = WrappingKeys {
        active: keys.active,
        previous: &[],
    };
    let policy = TotpPolicy {
        wrapping_keys: new_only,
        ..test_policy()
    };
    assert_eq!(
        first
            .verify_totp(attempt(102, &code(3, 102), &policy))
            .await?,
        old
    );
    assert_eq!(
        first
            .verify_totp(attempt(103, &code(3, 103), &test_policy()))
            .await,
        Err(FactorError::Invalid)
    );
    let before = replay(admin).await?;
    let identity_before = identity(admin, first.user).await?;
    sqlx::query(
        "ALTER TABLE aegaeon.audit_events_default ADD CONSTRAINT refuse_replacement
        CHECK (event_type <> 'auth.local.factorRecovery.completed.v1') NOT VALID",
    )
    .execute(admin)
    .await?;
    assert_eq!(
        enroll(first, 104, 8, Some(permit)).await,
        Err(FactorError::Unavailable)
    );
    assert_eq!(replay(admin).await?, before);
    assert_eq!(identity(admin, first.user).await?, identity_before);
    let spent: Option<i64> =
        sqlx::query_scalar("SELECT consumed_at FROM aegaeon.end_user_recovery_permits")
            .fetch_one(admin)
            .await?;
    assert!(spent.is_none());
    sqlx::query("ALTER TABLE aegaeon.audit_events_default DROP CONSTRAINT refuse_replacement")
        .execute(admin)
        .await?;
    enroll(first, 104, 8, Some(permit)).await?;
    let audit: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT event_type,actor_id,data FROM aegaeon.audit_events
         WHERE event_type LIKE 'auth.local.factorRecovery.%' ORDER BY event_type",
    )
    .fetch_all(admin)
    .await?;
    assert_eq!(audit.len(), 2);
    for (_, who, data) in audit {
        assert_eq!(who, actor.administrator_id.to_string());
        assert_eq!(
            data,
            serde_json::json!({"approvalEvidenceId":actor.evidence_id.to_string()})
        );
        assert!(!data.to_string().contains(&session.session_id.to_string()));
    }
    // The expensive verifier can finish even while another writer owns
    // the account row. The subsequent consume still rechecks current state.
    let code = first.issue_code().await?;
    let mut hold = admin.begin().await?;
    sqlx::query("SELECT id FROM aegaeon.end_users WHERE id=$1 FOR UPDATE")
        .bind(first.user)
        .execute(&mut *hold)
        .await?;
    tokio::time::timeout(Duration::from_secs(2), peer.prepare_code(code)).await??;
    hold.rollback().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_factor_management_containment() -> anyhow::Result<()> {
    in_database(async |admin, first, _peer| {
        enroll(first, 100, 3, None).await?;
        let code = first.issue_code().await?;
        let session = first
            .request_recovery(3000, n(900), Quota::Unauthenticated(n(2)), None)
            .await?;
        let options: sqlx::postgres::PgConnectOptions =
            std::env::var("AEGAEON_MANAGEMENT_DATABASE_URL")?.parse()?;
        let role = options.get_username().replace('"', "\"\"");
        let mut tx = admin.begin().await?;
        sqlx::query("SELECT id FROM aegaeon.end_users WHERE id=$1 FOR UPDATE")
            .bind(first.user)
            .execute(&mut *tx)
            .await?;
        sqlx::query(&format!("SET LOCAL ROLE \"{role}\""))
            .execute(&mut *tx)
            .await?;
        assert!(retire_account_factors(&mut tx, first.environment, first.user, 3002).await?);
        assert!(!retire_account_factors(&mut tx, first.environment, first.user, 3002).await?);
        tx.commit().await?;
        assert_eq!(replay(admin).await?, (100, 0, None));
        let closed: Option<i64> = sqlx::query_scalar(
            "SELECT closed_at FROM aegaeon.end_user_recovery_requests WHERE request_id=$1",
        )
        .bind(session.request_id)
        .fetch_one(admin)
        .await?;
        assert_eq!(closed, Some(3002));
        assert!(matches!(
            first
                .request_recovery(3003, n(900), Quota::Unauthenticated(n(2)), Some(code))
                .await,
            Err(FactorError::Invalid)
        ));
        Ok(())
    })
    .await
}

mod recovery_notifications;
mod revision_saturation;

mod authorized_totp;
