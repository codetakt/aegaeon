//! Two replica transactions share the one-use decision and the Environment budget.
use super::*;
use crate::test_utils::postgres_cleanup::{finish_database, quote_database_identifier};
use crate::web::hosted::cookies::LandingNonce;

async fn consume(store: &Store, nonce: &LandingNonce, link_deadline: i64) -> Result<()> {
    let mut tx = store.begin().await?;
    store.reserve_landing_import(&mut tx, nonce).await?;
    store
        .finish_landing_import(&mut tx, nonce, link_deadline)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn exercise(pool: &PgPool) -> anyhow::Result<()> {
    let env = Uuid::new_v4();
    let first = replica(pool.clone(), 1, env);
    let second = replica(pool.clone(), 1, env);
    let now = crate::web::hosted::now().unwrap();
    let browser = cookies::new_browser(&first);
    let token = cookies::landing_csrf(&first, &browser, None, now);
    let nonce = cookies::landing_nonce(&second, &browser, None, &token).unwrap();
    let deadline = nonce.expires_at;

    // A failed mail validation rolls back the reservation with the flow.
    assert!(matches!(
        consume(&first, &nonce, now).await,
        Err(Error::Refused)
    ));
    let (a, b) = tokio::join!(
        consume(&first, &nonce, deadline),
        consume(&second, &nonce, deadline)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(Error::Refused)) | (Err(Error::Refused), Ok(()))
    ));

    let fresh = cookies::landing_csrf(&second, &browser, None, now);
    let next = cookies::landing_nonce(&first, &browser, None, &fresh).unwrap();
    assert_ne!(nonce.id, next.id);
    let expired = LandingNonce {
        id: Uuid::new_v4(),
        issued_at: now - 300,
        expires_at: now,
    };
    assert!(matches!(
        consume(&first, &expired, deadline).await,
        Err(Error::Refused)
    ));

    // The competing reservations start with one slot available. Each result
    // observes its own row and all admissions committed before the capacity lock.
    sqlx::query("INSERT INTO hosted_invitation.landing_import SELECT $1, gen_random_uuid(), $2 FROM generate_series(1,9998)")
        .bind(env).bind(deadline).execute(pool).await?;
    let rival_token = cookies::landing_csrf(&second, &browser, None, now);
    let rival = cookies::landing_nonce(&first, &browser, None, &rival_token).unwrap();
    let (a, b) = tokio::join!(
        consume(&first, &next, deadline),
        consume(&second, &rival, deadline)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(Error::Unavailable)) | (Err(Error::Unavailable), Ok(()))
    ));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hosted_invitation.landing_import WHERE environment=$1",
    )
    .bind(env)
    .fetch_one(pool)
    .await?;
    assert_eq!(count, 10_000);

    let other = replica(pool.clone(), 1, Uuid::new_v4());
    let other_browser = cookies::new_browser(&other);
    let other_token = cookies::landing_csrf(&other, &other_browser, None, now);
    let untouched = cookies::landing_nonce(&other, &other_browser, None, &other_token).unwrap();
    consume(&other, &untouched, deadline).await.unwrap();

    sqlx::query("UPDATE hosted_invitation.landing_import SET expires_at=$2 WHERE environment=$1")
        .bind(env)
        .bind(now)
        .execute(pool)
        .await?;
    let mut tx = first.begin().await.unwrap();
    first.prune_landing_imports(&mut tx).await.unwrap();
    tx.commit().await?;
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hosted_invitation.landing_import WHERE environment=$1",
    )
    .bind(env)
    .fetch_one(pool)
    .await?;
    assert_eq!(remaining, 10_000 - 128);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL for concurrent hosted imports"]
async fn pg_hosted_landing_import_commits_once_and_bounds_receipts() -> anyhow::Result<()> {
    let options: sqlx::postgres::PgConnectOptions =
        std::env::var("AEGAEON_TEST_ADMIN_DATABASE_URL")?.parse()?;
    let database = format!("hosted_nonce_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await?;
    sqlx::query(&format!(
        "CREATE DATABASE {}",
        quote_database_identifier(&database)
    ))
    .execute(&admin)
    .await?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_lazy_with(options.database(&database));
    let result = async {
        setup_schema(&pool, pool.connect_options().get_username()).await?;
        exercise(&pool).await
    }
    .await;
    finish_database(&admin, &pool, &database, Duration::from_secs(5)).await?;
    result
}
