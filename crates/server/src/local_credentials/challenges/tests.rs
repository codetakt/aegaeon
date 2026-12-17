use super::*;
use crate::test_utils::postgres_cleanup::{close_pool, finish_database};
use aegaeon_pure::local_auth::challenge::ClientData;
use anyhow::ensure;
use sqlx::{postgres::PgPoolOptions, Executor};
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(5);

fn id() -> NonZeroU128 {
    NonZeroU128::new(Uuid::new_v4().as_u128()).expect("v4 UUID")
}

fn binding(purpose: Purpose) -> Binding<'static> {
    Binding {
        purpose,
        rp_id: "issuer.example",
        origin: "https://issuer.example:8443",
    }
}

fn response<'a>(bytes: &'a [u8], ceremony_type: &'static str) -> ClientData<'a> {
    ClientData {
        challenge: bytes,
        ceremony_type,
        origin: "https://issuer.example:8443",
        cross_origin: false,
        top_origin: None,
    }
}

async fn outstanding(pool: &PgPool) -> anyhow::Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM aegaeon.runtime_webauthn_challenges")
            .fetch_one(pool)
            .await?,
    )
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL for end-user WebAuthn reservations"]
async fn pg_webauthn_challenges() -> anyhow::Result<()> {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("AEGAEON_TEST_ADMIN_DATABASE_URL")?)
        .await?;
    let db = format!("initialization_webauthn_{}", Uuid::new_v4().simple());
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
    let result = exercise(&observer, &primary, &replica).await;
    let closed = tokio::join!(close_pool(&primary, LIMIT), close_pool(&replica, LIMIT));
    let cleaned = finish_database(&admin, &observer, &db, LIMIT).await;
    if closed.0.is_err() || closed.1.is_err() || cleaned.is_err() {
        anyhow::bail!("cleanup {closed:?} {cleaned:?}, test {result:?}");
    }
    result
}

async fn exercise(pool: &PgPool, primary: &PgPool, replica: &PgPool) -> anyhow::Result<()> {
    let env = crate::web::test_support::setup_test_environment(primary).await?;
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.end_users (environment_id,subject,status)
            VALUES ($1,$2,'ACTIVE') RETURNING id",
    )
    .bind(env.environment_id)
    .bind(format!("webauthn-{}", Uuid::new_v4()))
    .fetch_one(primary)
    .await?;
    let account = NonZeroU128::new(user.as_u128()).expect("account");
    let environment = NonZeroU128::new(env.environment_id.as_u128()).expect("environment");
    let tx = Transaction {
        environment,
        browser: id(),
    };
    let selection = Selection::new(Uuid::new_v4(), Uuid::new_v4())?;
    let first = PostgresChallenges::new(primary.clone(), selection, env.environment_id)?;
    let second = PostgresChallenges::new(replica.clone(), selection, env.environment_id)?;
    let changed = PostgresChallenges::new(
        replica.clone(),
        Selection::new(selection.deployment_id(), Uuid::new_v4())?,
        env.environment_id,
    )?;
    let live = binding(Purpose::DiscoverableSignIn);
    ensure!(first.issue(tx, live, 119).await.is_err());
    ensure!(first
        .issue(tx, binding(Purpose::AccountSignIn { account: id() }), 120)
        .await
        .is_err());
    ensure!(outstanding(pool).await? == 0);
    let bytes = first.issue(tx, live, 120).await?;
    ensure!(second.issue(tx, live, 300).await.is_err());
    for (store, other) in [
        (
            &second,
            Transaction {
                environment: id(),
                ..tx
            },
        ),
        (
            &first,
            Transaction {
                browser: id(),
                ..tx
            },
        ),
        (&changed, tx),
    ] {
        ensure!(store.consume(other, |_| Some(())).await?.is_none());
    }
    ensure!(outstanding(pool).await? == 1);

    // Hold both independent pools at the row lock before allowing either
    // writer through. No sleeps or assumptions about task scheduling.
    let mut blocker = pool.begin().await?;
    sqlx::query("SELECT FROM aegaeon.runtime_webauthn_challenges FOR UPDATE")
        .execute(&mut *blocker)
        .await?;
    let release = async {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_stat_activity
                    WHERE datname=current_database() AND wait_event_type='Lock'
                    AND query LIKE 'DELETE FROM aegaeon.runtime_webauthn_challenges%'",
                )
                .fetch_one(pool)
                .await?;
                if waiting == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            Ok::<_, sqlx::Error>(())
        })
        .await??;
        blocker.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let verify = |claim: Claimed<'_>| {
        claim
            .matches(live, &response(&bytes, "webauthn.get"))
            .then_some(())
    };
    let (a, b, unlocked) = tokio::join!(
        first.consume(tx, verify),
        second.consume(tx, verify),
        release
    );
    unlocked?;
    ensure!(a?.is_some() ^ b?.is_some());
    ensure!(second.consume(tx, verify).await?.is_none());
    ensure!(outstanding(pool).await? == 0);

    for (purpose, kind) in [
        (Purpose::AccountSignIn { account }, "webauthn.get"),
        (
            Purpose::Enrollment {
                account,
                session: id(),
            },
            "webauthn.create",
        ),
        (
            Purpose::RecoveryEnrollment {
                account,
                permit: id(),
            },
            "webauthn.create",
        ),
        (
            Purpose::StepUp {
                account,
                challenge: id(),
            },
            "webauthn.get",
        ),
        (
            Purpose::SecondFactor {
                account,
                primary: id(),
            },
            "webauthn.get",
        ),
    ] {
        let current = binding(purpose);
        let bytes = first.issue(tx, current, 300).await?;
        let accepted = second
            .consume(tx, |claim| {
                claim
                    .matches(current, &response(&bytes, kind))
                    .then_some(())
            })
            .await?;
        ensure!(accepted.is_some());
    }
    invalid_finishes(pool, &first, &second, tx, live).await?;
    failed_commits(pool, &first, &second, tx, live).await
}

async fn invalid_finishes(
    pool: &PgPool,
    first: &PostgresChallenges,
    second: &PostgresChallenges,
    tx: Transaction,
    live: Binding<'_>,
) -> anyhow::Result<()> {
    first.issue(tx, live, 120).await?;
    let mut called = false;
    let parsed = first
        .consume(tx, |_| {
            called = true;
            // A malformed body must not leave another attempt available.
            serde_json::from_slice::<serde_json::Value>(b"{").ok()
        })
        .await?;
    ensure!(called && parsed.is_none());
    ensure!(second.consume(tx, |_| Some(())).await?.is_none());
    let mut wrong = second.issue(tx, live, 120).await?;
    wrong[31] ^= 1;
    ensure!(first
        .consume(tx, |claim| claim
            .matches(live, &response(&wrong, "webauthn.get"))
            .then_some(()))
        .await?
        .is_none());
    ensure!(outstanding(pool).await? == 0);
    let bytes = first.issue(tx, live, 120).await?;
    let other = binding(Purpose::AccountSignIn { account: id() });
    ensure!(second
        .consume(tx, |claim| claim
            .matches(other, &response(&bytes, "webauthn.get"))
            .then_some(()))
        .await?
        .is_none());
    ensure!(outstanding(pool).await? == 0);
    for (offset, cleanup) in [(-500, false), (500, false), (-500, true)] {
        first.issue(tx, live, 120).await?;
        sqlx::query("UPDATE aegaeon.runtime_webauthn_challenges
            SET issued_at_epoch_secs=issued_at_epoch_secs+$1, expires_at_epoch_secs=expires_at_epoch_secs+$1,
                expires_at=to_timestamp(expires_at_epoch_secs+$1)").bind(i64::from(offset)).execute(pool).await?;
        if cleanup {
            second.cleanup_expired().await?;
        } else {
            ensure!(second.consume(tx, |_| Some(())).await?.is_none());
        }
        ensure!(outstanding(pool).await? == 0);
    }
    Ok(())
}

async fn failed_commits(
    pool: &PgPool,
    first: &PostgresChallenges,
    second: &PostgresChallenges,
    tx: Transaction,
    live: Binding<'_>,
) -> anyhow::Result<()> {
    // Each statement can return its row. The failure is deferred to COMMIT.
    sqlx::raw_sql(
        "CREATE FUNCTION reject_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'deferred rejection'; END $$;
        CREATE CONSTRAINT TRIGGER fail_issue AFTER INSERT ON aegaeon.runtime_webauthn_challenges
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_commit();
        CREATE CONSTRAINT TRIGGER fail_finish AFTER DELETE ON aegaeon.runtime_webauthn_challenges
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_commit();",
    )
    .execute(pool)
    .await?;
    ensure!(first.issue(tx, live, 120).await.is_err());
    ensure!(outstanding(pool).await? == 0);
    pool.execute("DROP TRIGGER fail_issue ON aegaeon.runtime_webauthn_challenges")
        .await?;
    let bytes = first.issue(tx, live, 120).await?;
    let mut called = false;
    let failed = second
        .consume(tx, |_| {
            called = true;
            Some(())
        })
        .await;
    ensure!(failed.is_err() && !called);
    ensure!(outstanding(pool).await? == 1);
    pool.execute("DROP TRIGGER fail_finish ON aegaeon.runtime_webauthn_challenges")
        .await?;
    let recovered = first
        .consume(tx, |claim| {
            claim
                .matches(live, &response(&bytes, "webauthn.get"))
                .then_some(())
        })
        .await?;
    ensure!(recovered.is_some() && outstanding(pool).await? == 0);
    Ok(())
}
