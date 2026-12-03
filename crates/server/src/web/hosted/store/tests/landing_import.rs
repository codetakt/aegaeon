//! Two replica transactions share the one-use decision and the Environment budget.
use super::*;
use crate::web::hosted::cookies::LandingNonce;

async fn consume(store: &Store, nonce: &LandingNonce, link_deadline: i64) -> Result<()> {
    let link = invitation(store.environment, link_deadline);
    consume_link(store, nonce, &link, link_deadline).await
}

async fn consume_link(
    store: &Store,
    nonce: &LandingNonce,
    link: &MailLink,
    deadline: i64,
) -> Result<()> {
    let mut tx = store.begin().await?;
    store.reserve_landing_import(&mut tx, nonce, link).await?;
    store
        .finish_landing_import(&mut tx, nonce, deadline)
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
    // The previous schema did not record the mail purpose. Preserve the last
    // place for a follow-up when the original-invitation budget is exhausted.
    assert!(matches!(
        consume(&first, &next, deadline).await,
        Err(Error::Unavailable)
    ));
    let mut proof = invitation(env, now);
    proof.template = "organization_identity_registration".into();
    let (a, b) = tokio::join!(
        consume_link(&first, &next, &proof, deadline),
        consume_link(&second, &rival, &proof, deadline)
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
    with_hosted_schema(exercise).await
}

async fn consume_fresh(store: &Store, link: &MailLink, now: i64) -> Result<()> {
    let nonce = LandingNonce {
        id: Uuid::new_v4(),
        issued_at: now,
        expires_at: now + 300,
    };
    consume_link(store, &nonce, link, link.expires_at).await
}

async fn receipt_partitions(pool: &PgPool) -> anyhow::Result<()> {
    let env = Uuid::new_v4();
    let first = replica(pool.clone(), 1, env);
    let second = replica(pool.clone(), 1, env);
    let now = crate::web::hosted::now().unwrap();
    let original = invitation(env, now);
    let mut related = original.clone();
    related.template = "organization_recipient_challenge".into();

    sqlx::query(
        "INSERT INTO hosted_invitation.landing_import
        SELECT $1,gen_random_uuid(),$2,$3,$4,true FROM generate_series(1,63)",
    )
    .bind(env)
    .bind(now + 300)
    .bind(original.domain_id)
    .bind(original.invitation_id)
    .execute(pool)
    .await?;
    let (left, right) = tokio::join!(
        consume_fresh(&first, &original, now),
        consume_fresh(&second, &original, now)
    );
    assert!(matches!(
        (left, right),
        (Ok(()), Err(Error::Unavailable)) | (Err(Error::Unavailable), Ok(()))
    ));
    consume_fresh(&first, &related, now).await.unwrap();
    let other = invitation(env, now);
    consume_fresh(&second, &other, now).await.unwrap();

    sqlx::query(
        "INSERT INTO hosted_invitation.landing_import
        SELECT $1,gen_random_uuid(),$2,$3,$4,false FROM generate_series(1,63)",
    )
    .bind(env)
    .bind(now + 300)
    .bind(original.domain_id)
    .bind(original.invitation_id)
    .execute(pool)
    .await?;
    assert!(matches!(
        consume_fresh(&first, &related, now).await,
        Err(Error::Unavailable)
    ));
    consume_fresh(&second, &other, now).await.unwrap();

    sqlx::query("INSERT INTO hosted_invitation.landing_import
        SELECT $1,gen_random_uuid(),$2,gen_random_uuid(),gen_random_uuid(),true FROM generate_series(1,7934)")
        .bind(env).bind(now+300).execute(pool).await?;
    assert!(matches!(
        consume_fresh(&first, &other, now).await,
        Err(Error::Unavailable)
    ));
    let mut next_proof = other;
    next_proof.template = "organization_identity_registration".into();
    consume_fresh(&second, &next_proof, now).await.unwrap();
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL for hosted mail receipt budgets"]
async fn pg_hosted_import_quota_preserves_capacity_for_proofs_and_other_invitations(
) -> anyhow::Result<()> {
    with_hosted_schema(receipt_partitions).await
}
