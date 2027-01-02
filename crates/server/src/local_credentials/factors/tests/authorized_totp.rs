use super::*;
use crate::local_credentials::LocalCredentialAuthority;

const PRIMARY_TIME: u64 = 3_000;

async fn password(
    store: &AccountFactors,
    admin: &PgPool,
) -> anyhow::Result<LocalCredentialAuthority> {
    let credential: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status)
         VALUES($1,'authorized-totp-primary-fixture','ACTIVE') RETURNING id",
    )
    .bind(store.user)
    .fetch_one(&store.pool)
    .await?;
    let (issuer, subject, revision): (String, String, i64) = sqlx::query_as(
        "SELECT e.issuer_url,u.subject,u.organization_identity_revision
         FROM aegaeon.end_users u JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
         WHERE u.id=$1",
    )
    .bind(store.user)
    .fetch_one(admin)
    .await?;
    LocalCredentialAuthority::new_v2_password_only(
        issuer,
        store.environment,
        store.user,
        subject,
        revision,
        credential,
        1,
    )
    .map_err(anyhow::Error::msg)
}

async fn authorized_enroll(
    store: &AccountFactors,
    step: i64,
    seed: u8,
    primary: &LocalCredentialAuthority,
    expected: Option<Incarnation>,
) -> Result<Incarnation, FactorError> {
    store
        .enroll_totp_authorized(
            attempt(step, &code(seed, step.try_into().unwrap()), &test_policy()),
            SeedAlgorithm::Sha256,
            Zeroizing::new(vec![seed; 32]),
            primary,
            PRIMARY_TIME,
            expected,
        )
        .await
}

async fn counts(admin: &PgPool) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT count(*),count(*) FILTER (WHERE revoked_at IS NULL)
                   FROM aegaeon.end_user_totp_factors",
    )
    .fetch_one(admin)
    .await
}

async fn assert_active(admin: &PgPool, expected: Incarnation) -> anyhow::Result<()> {
    let row: (Uuid, i64) = sqlx::query_as(
        "SELECT id,security_revision FROM aegaeon.end_user_totp_factors WHERE revoked_at IS NULL",
    )
    .fetch_one(admin)
    .await?;
    assert_eq!(row, (expected.id, expected.revision));
    Ok(())
}

fn wrong_code(seed: u8, step: u64) -> String {
    let actual = [code(seed, step - 1), code(seed, step), code(seed, step + 1)];
    (0..4)
        .map(|value| format!("{value:06}"))
        .find(|value| !actual.contains(value))
        .unwrap()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_primary_scope_and_revocation_precede_budget() -> anyhow::Result<()>
{
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let (credential, revision) = primary.password_factor().unwrap();
        let wrong_issuer = LocalCredentialAuthority::new_v2_password_only(
            format!("{}/other", primary.issuer().trim_end_matches('/')),
            first.environment, first.user, primary.subject().into(), primary.identity_revision(),
            credential, revision.unwrap(),
        ).map_err(anyhow::Error::msg)?;
        let wrong_user = LocalCredentialAuthority::new_v2_password_only(
            primary.issuer().into(), first.environment, Uuid::new_v4(), primary.subject().into(),
            primary.identity_revision(), credential, revision.unwrap(),
        ).map_err(anyhow::Error::msg)?;
        let wrong_environment = LocalCredentialAuthority::new_v2_password_only(
            primary.issuer().into(), Uuid::new_v4(), first.user, primary.subject().into(),
            primary.identity_revision(), credential, revision.unwrap(),
        ).map_err(anyhow::Error::msg)?;
        let legacy = LocalCredentialAuthority::new_v1_for_test(
            primary.issuer().into(), first.environment, first.user, primary.subject().into(),
            credential, primary.identity_revision(),
        );
        for bad in [&wrong_issuer, &wrong_user, &wrong_environment, &legacy] {
            assert_eq!(authorized_enroll(first, 100, 3, bad, None).await, Err(FactorError::Invalid));
        }
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.end_user_totp_replay_state")
            .fetch_one(admin).await?;
        assert_eq!(rows, 0);
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        sqlx::query("UPDATE aegaeon.end_user_password_credentials
                    SET status='REVOKED',security_revision=security_revision+1 WHERE end_user_id=$1")
            .bind(first.user).execute(admin).await?;
        let policy = test_policy();
        assert_eq!(first.verify_totp_authorized(attempt(101, &code(3,101), &policy), &primary, PRIMARY_TIME, factor).await,
            Err(FactorError::Invalid));
        assert_eq!(first.revoke_totp_authorized(attempt(101, &code(3,101), &policy), &primary, PRIMARY_TIME, factor, async |_| Ok(())).await,
            Err(FactorError::Invalid));
        assert_eq!(first.verify_totp_for_rotation_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,factor).await,
            Err(FactorError::Invalid));
        assert_eq!(authorized_enroll(first, 101, 4, &primary, Some(factor)).await, Err(FactorError::Invalid));
        assert_eq!(replay(admin).await?, (100,0,None));
        assert_active(admin, factor).await
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_exact_incarnation_and_shared_replay() -> anyhow::Result<()> {
    in_database(async |admin, first, peer| {
        let primary = password(first, admin).await?;
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        let policy = test_policy();
        for stale in [Incarnation { id: Uuid::new_v4(), ..factor },
                      Incarnation { revision: factor.revision+1, ..factor }] {
            assert_eq!(first.verify_totp_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,stale).await,
                Err(FactorError::Invalid));
            assert_eq!(first.revoke_totp_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,stale, async |_| Ok(())).await,
                Err(FactorError::Invalid));
            assert_eq!(authorized_enroll(first,101,4,&primary,Some(stale)).await,Err(FactorError::Invalid));
            assert_eq!(first.verify_totp_for_rotation_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,stale).await,
                Err(FactorError::Invalid));
        }
        assert_eq!(replay(admin).await?, (100,0,None));
        let digits = code(3,101);
        let (a,b) = tokio::join!(
            first.verify_totp_authorized(attempt(101,&digits,&policy),&primary, PRIMARY_TIME,factor),
            peer.verify_totp_authorized(attempt(101,&digits,&policy),&primary, PRIMARY_TIME,factor),
        );
        assert!(matches!((a,b),(Ok(v),Err(FactorError::Invalid)) | (Err(FactorError::Invalid),Ok(v)) if v==factor));
        assert_eq!(replay(admin).await?, (101,1,None));
        assert_active(admin,factor).await
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_rotation_and_retirement_never_reset_history() -> anyhow::Result<()>
{
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let old = authorized_enroll(first, 100, 3, &primary, None).await?;
        let policy = test_policy();
        let bad = wrong_code(3, 101);
        for _ in 0..2 {
            assert_eq!(
                first
                    .verify_totp_authorized(
                        attempt(101, &bad, &policy),
                        &primary,
                        PRIMARY_TIME,
                        old
                    )
                    .await,
                Err(FactorError::Invalid)
            );
        }
        first
            .verify_totp_for_rotation_authorized(
                attempt(101, &code(3, 101), &policy),
                &primary,
                PRIMARY_TIME,
                old,
            )
            .await?;
        assert_eq!(replay(admin).await?, (101, 2, None));
        let current = authorized_enroll(first, 102, 4, &primary, Some(old)).await?;
        assert_ne!(old.id, current.id);
        assert_eq!(replay(admin).await?, (102, 2, None));
        assert_eq!(
            first
                .verify_totp_authorized(
                    attempt(103, &code(4, 103), &policy),
                    &primary,
                    PRIMARY_TIME,
                    old
                )
                .await,
            Err(FactorError::Invalid)
        );
        first
            .revoke_totp_authorized(
                attempt(103, &code(4, 103), &policy),
                &primary,
                PRIMARY_TIME,
                current,
                async |_| Ok(()),
            )
            .await?;
        assert_eq!(replay(admin).await?, (103, 2, None));
        assert_eq!(counts(admin).await?, (2, 0));
        assert_eq!(
            authorized_enroll(first, 104, 7, &primary, None).await,
            Err(FactorError::Invalid)
        );
        assert_eq!(
            authorized_enroll(first, 104, 7, &primary, Some(current)).await,
            Err(FactorError::Invalid)
        );
        // Even an administrative pruning of factor rows cannot turn retirement
        // into password-only enrollment. The durable UUID ledger retains history.
        sqlx::query("DELETE FROM aegaeon.end_user_totp_factors")
            .execute(admin)
            .await?;
        assert_eq!(
            authorized_enroll(first, 104, 7, &primary, None).await,
            Err(FactorError::Invalid)
        );
        assert_eq!(replay(admin).await?, (103, 2, None));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_lockout_and_failed_enrollment_preserve_budget(
) -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        let policy = test_policy();
        let bad = wrong_code(3, 101);
        for _ in 0..3 {
            assert_eq!(
                first
                    .verify_totp_authorized(
                        attempt(101, &bad, &policy),
                        &primary,
                        PRIMARY_TIME,
                        factor
                    )
                    .await,
                Err(FactorError::Invalid)
            );
        }
        let locked = (100, 3, Some(3150));
        assert_eq!(replay(admin).await?, locked);
        assert_eq!(
            authorized_enroll(first, 103, 4, &primary, Some(factor)).await,
            Err(FactorError::Invalid)
        );
        assert_eq!(
            first
                .revoke_totp_authorized(
                    attempt(103, &code(3, 103), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor,
                    async |_| Ok(())
                )
                .await,
            Err(FactorError::Invalid)
        );
        assert_eq!(replay(admin).await?, locked);
        first.revoke(FactorKind::Totp, factor, 3090).await?;
        assert_eq!(
            authorized_enroll(first, 104, 4, &primary, None).await,
            Err(FactorError::Invalid)
        );
        assert_eq!(replay(admin).await?, locked);
        assert_eq!(counts(admin).await?, (1, 0));
        Ok(())
    })
    .await
}

async fn commit_fault(admin: &PgPool, enabled: bool) -> anyhow::Result<()> {
    if enabled {
        sqlx::raw_sql("CREATE OR REPLACE FUNCTION aegaeon.totp_test_commit_fault() RETURNS trigger
            LANGUAGE plpgsql AS $test$ BEGIN RAISE EXCEPTION 'owned deferred TOTP test failure'; END; $test$;
            CREATE CONSTRAINT TRIGGER totp_test_commit_fault AFTER INSERT OR UPDATE
              ON aegaeon.end_user_totp_replay_state DEFERRABLE INITIALLY DEFERRED
              FOR EACH ROW EXECUTE FUNCTION aegaeon.totp_test_commit_fault();")
            .execute(admin).await?;
    } else {
        sqlx::query("DROP TRIGGER totp_test_commit_fault ON aegaeon.end_user_totp_replay_state")
            .execute(admin)
            .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_commit_failure_returns_no_proof_and_rolls_back(
) -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        commit_fault(admin, true).await?;
        assert_eq!(
            authorized_enroll(first, 100, 3, &primary, None).await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(counts(admin).await?, (0, 0));
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM aegaeon.end_user_totp_replay_state")
                .fetch_one(admin)
                .await?;
        assert_eq!(rows, 0);
        commit_fault(admin, false).await?;
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        let policy = test_policy();
        commit_fault(admin, true).await?;
        assert_eq!(
            first
                .verify_totp_authorized(
                    attempt(101, &code(3, 101), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor
                )
                .await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(
            first
                .revoke_totp_authorized(
                    attempt(101, &code(3, 101), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor,
                    async |_| Ok(())
                )
                .await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(
            authorized_enroll(first, 101, 4, &primary, Some(factor)).await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(
            first
                .verify_totp_for_rotation_authorized(
                    attempt(101, &code(3, 101), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor
                )
                .await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(replay(admin).await?, (100, 0, None));
        assert_eq!(counts(admin).await?, (1, 1));
        assert_active(admin, factor).await?;
        let claims: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegaeon.end_user_retired_factor_ids WHERE factor_kind='totp'",
        )
        .fetch_one(admin)
        .await?;
        assert_eq!(claims, 1);
        commit_fault(admin, false).await?;
        assert_eq!(
            first
                .verify_totp_authorized(
                    attempt(101, &code(3, 101), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor
                )
                .await?,
            factor
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_statement_failure_rolls_back_floor_and_factor(
) -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        sqlx::query(
            "ALTER TABLE aegaeon.end_user_totp_factors ADD CONSTRAINT totp_test_refuse_rotation
                    CHECK (revoked_at IS NULL) NOT VALID",
        )
        .execute(admin)
        .await?;
        assert_eq!(
            authorized_enroll(first, 101, 4, &primary, Some(factor)).await,
            Err(FactorError::Unavailable)
        );
        let policy = test_policy();
        assert_eq!(
            first
                .revoke_totp_authorized(
                    attempt(101, &code(3, 101), &policy),
                    &primary,
                    PRIMARY_TIME,
                    factor,
                    async |_| Ok(())
                )
                .await,
            Err(FactorError::Unavailable)
        );
        assert_eq!(replay(admin).await?, (100, 0, None));
        assert_active(admin, factor).await?;
        assert_eq!(counts(admin).await?, (1, 1));
        sqlx::query(
            "ALTER TABLE aegaeon.end_user_totp_factors DROP CONSTRAINT totp_test_refuse_rotation",
        )
        .execute(admin)
        .await?;
        first
            .revoke_totp_authorized(
                attempt(101, &code(3, 101), &policy),
                &primary,
                PRIMARY_TIME,
                factor,
                async |_| Ok(()),
            )
            .await?;
        assert_eq!(replay(admin).await?, (101, 0, None));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_account_cutoff_precedes_budget() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary=password(first,admin).await?;
        let factor=authorized_enroll(first,100,3,&primary,None).await?;
        sqlx::query("UPDATE aegaeon.end_users SET organization_identity_revision=organization_identity_revision+1
                    WHERE id=$1").bind(first.user).execute(admin).await?;
        let policy=test_policy();
        assert_eq!(first.verify_totp_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,factor).await,
            Err(FactorError::Invalid));
        assert_eq!(first.revoke_totp_authorized(attempt(101,&code(3,101),&policy),&primary, PRIMARY_TIME,factor, async |_| Ok(())).await,
            Err(FactorError::Invalid));
        assert_eq!(authorized_enroll(first,101,4,&primary,Some(factor)).await,Err(FactorError::Invalid));
        assert_eq!(replay(admin).await?,(100,0,None));
        assert_active(admin,factor).await
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_first_confirmation_preserves_lockout() -> anyhow::Result<()> {
    in_database(async |admin,first,_| {
        let primary=password(first,admin).await?;
        let policy=test_policy();let bad=wrong_code(3,100);
        for _ in 0..3 {
            assert_eq!(first.enroll_totp_authorized(attempt(100,&bad,&policy),SeedAlgorithm::Sha256,
                Zeroizing::new(vec![3;32]),&primary, PRIMARY_TIME,None).await,Err(FactorError::Invalid));
        }
        let state: (Option<i64>,i32,Option<i64>)=sqlx::query_as(
            "SELECT last_accepted_step,consecutive_failures,locked_until FROM aegaeon.end_user_totp_replay_state",
        ).fetch_one(admin).await?;
        assert_eq!(state,(None,3,Some(3120)));
        assert_eq!(counts(admin).await?,(0,0));
        assert_eq!(authorized_enroll(first,101,3,&primary,None).await,Err(FactorError::Invalid));
        let factor=authorized_enroll(first,104,3,&primary,None).await?;
        assert_eq!(replay(admin).await?,(104,3,Some(3120)));
        first.verify_totp_authorized(attempt(105,&code(3,105),&policy),&primary, PRIMARY_TIME,factor).await?;
        assert_eq!(replay(admin).await?,(105,0,None));
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_parallel_first_enrollment_creates_one_factor(
) -> anyhow::Result<()> {
    in_database(async |admin, first, peer| {
        let primary = password(first, admin).await?;
        let (a, b) = tokio::join!(
            authorized_enroll(first, 100, 3, &primary, None),
            authorized_enroll(peer, 100, 4, &primary, None)
        );
        let factor = match (a, b) {
            (Ok(factor), Err(FactorError::Invalid)) | (Err(FactorError::Invalid), Ok(factor)) => {
                factor
            }
            other => anyhow::bail!("expected exactly one first enrollment, got {other:?}"),
        };
        assert_eq!(counts(admin).await?, (1, 1));
        assert_eq!(replay(admin).await?, (100, 0, None));
        assert_active(admin, factor).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_clock_skew_is_environment_bounded() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let strict = TotpPolicy {
            skew_steps: 0,
            ..test_policy()
        };
        let future = code(3, 101);
        let present = code(3, 100);
        assert_ne!(future, present);
        assert_eq!(
            first
                .enroll_totp_authorized(
                    attempt(100, &future, &strict),
                    SeedAlgorithm::Sha256,
                    Zeroizing::new(vec![3; 32]),
                    &primary,
                    PRIMARY_TIME,
                    None
                )
                .await,
            Err(FactorError::Invalid)
        );
        let factor = first
            .enroll_totp_authorized(
                attempt(100, &present, &strict),
                SeedAlgorithm::Sha256,
                Zeroizing::new(vec![3; 32]),
                &primary,
                PRIMARY_TIME,
                None,
            )
            .await?;
        assert_eq!(replay(admin).await?, (100, 1, None));
        first
            .verify_totp_authorized(
                attempt(101, &future, &strict),
                &primary,
                PRIMARY_TIME,
                factor,
            )
            .await?;
        let previous = code(3, 102);
        let present = code(3, 103);
        let future = code(3, 104);
        assert_ne!(previous, present);
        assert_ne!(future, present);
        for rejected in [&previous, &future] {
            assert_eq!(
                first
                    .verify_totp_authorized(
                        attempt(103, rejected, &strict),
                        &primary,
                        PRIMARY_TIME,
                        factor
                    )
                    .await,
                Err(FactorError::Invalid)
            );
        }
        assert_eq!(replay(admin).await?, (101, 2, None));
        first
            .verify_totp_authorized(
                attempt(103, &present, &strict),
                &primary,
                PRIMARY_TIME,
                factor,
            )
            .await?;
        let loose = test_policy();
        first
            .verify_totp_authorized(
                attempt(105, &code(3, 104), &loose),
                &primary,
                PRIMARY_TIME,
                factor,
            )
            .await?;
        first
            .verify_totp_authorized(
                attempt(105, &code(3, 106), &loose),
                &primary,
                PRIMARY_TIME,
                factor,
            )
            .await?;
        let invalid = TotpPolicy {
            skew_steps: 2,
            ..test_policy()
        };
        assert_eq!(
            first
                .verify_totp_authorized(
                    attempt(107, &code(3, 107), &invalid),
                    &primary,
                    PRIMARY_TIME,
                    factor
                )
                .await,
            Err(FactorError::Invalid)
        );
        assert_eq!(replay(admin).await?, (106, 0, None));
        assert_ne!(code(3, 107), code(3, 108));
        assert_eq!(
            first
                .revoke_totp_authorized(
                    attempt(108, &code(3, 107), &strict),
                    &primary,
                    PRIMARY_TIME,
                    factor,
                    async |_| Ok(())
                )
                .await,
            Err(FactorError::Invalid)
        );
        assert_active(admin, factor).await?;
        first
            .revoke_totp_authorized(
                attempt(108, &code(3, 108), &strict),
                &primary,
                PRIMARY_TIME,
                factor,
                async |_| Ok(()),
            )
            .await?;
        assert_eq!(replay(admin).await?, (108, 1, None));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_local_totp_authorized_rechecks_password_time_on_all_actions() -> anyhow::Result<()> {
    in_database(async |admin, first, _| {
        let primary = password(first, admin).await?;
        let factor = authorized_enroll(first, 100, 3, &primary, None).await?;
        let policy = test_policy();
        // Only the account cutoff changes. The identity revision and both
        // credential incarnations are still exactly the ones we proved.
        sqlx::query(
            "UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1",
        )
        .bind(first.user)
        .bind(i64::try_from(PRIMARY_TIME)?)
        .execute(admin)
        .await?;
        let digits = code(3, 101);
        let check = || attempt(101, &digits, &policy);
        for proof in [PRIMARY_TIME - 1, PRIMARY_TIME] {
            assert_eq!(
                first
                    .verify_totp_authorized(check(), &primary, proof, factor)
                    .await,
                Err(FactorError::Invalid)
            );
            assert_eq!(
                first
                    .verify_totp_for_rotation_authorized(check(), &primary, proof, factor)
                    .await,
                Err(FactorError::Invalid)
            );
            assert_eq!(
                first
                    .revoke_totp_authorized(check(), &primary, proof, factor, async |_| Ok(()))
                    .await,
                Err(FactorError::Invalid)
            );
            assert_eq!(
                first
                    .enroll_totp_authorized(
                        attempt(101, &code(4, 101), &policy),
                        SeedAlgorithm::Sha256,
                        Zeroizing::new(vec![4; 32]),
                        &primary,
                        proof,
                        Some(factor)
                    )
                    .await,
                Err(FactorError::Invalid)
            );
        }
        assert_active(admin, factor).await?;
        assert_eq!(replay(admin).await?, (100, 0, None));
        assert_eq!(
            first
                .verify_totp_authorized(check(), &primary, PRIMARY_TIME + 1, factor)
                .await?,
            factor
        );
        Ok(())
    })
    .await
}
