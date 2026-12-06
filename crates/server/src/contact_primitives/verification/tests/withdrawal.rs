use super::*;

async fn capacity(pool: &PgPool, env: Uuid) -> TestResult<(i32, i32)> {
    Ok(sqlx::query_as(
        "SELECT active_messages,retained_messages FROM aegaeon.notification_queue_capacity
         WHERE environment_id=$1",
    )
    .bind(env)
    .fetch_one(pool)
    .await?)
}

pub(super) async fn roll_back_with_queued_notices(
    pool: &PgPool,
    env: Uuid,
    user: Uuid,
) -> TestResult {
    let queued = "SELECT count(*) FROM aegaeon.notification_messages
                  WHERE environment_id=$1 AND purpose='contact_changed'
                    AND state<>'terminal' AND encrypted_payload IS NOT NULL";
    let before: i64 = sqlx::query_scalar(queued).bind(env).fetch_one(pool).await?;
    assert_eq!(before, 2);
    let initial = capacity(pool, env).await?;
    let mut tx = pool.begin().await?;
    let released = release(&mut tx, env, user).await?;
    assert_eq!(released, (Some("third@example.test".to_owned()), true));
    let remaining: i64 = sqlx::query_scalar(queued)
        .bind(env)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(remaining, 0);
    tx.rollback().await?;
    let restored: i64 = sqlx::query_scalar(queued).bind(env).fetch_one(pool).await?;
    assert_eq!(restored, before);
    assert_eq!(capacity(pool, env).await?, initial);
    Ok(())
}

pub(super) async fn release_with_pending_proof(
    pool: &PgPool,
    env: Uuid,
    user: Uuid,
    pending: Uuid,
    unrelated: Uuid,
) -> TestResult {
    let initial = capacity(pool, env).await?;
    let mut tx = pool.begin().await?;
    let released = release(&mut tx, env, user).await?;
    assert_eq!(released, (Some("third@example.test".to_owned()), true));
    tx.commit().await?;
    let (active, retained) = capacity(pool, env).await?;
    assert_eq!((active, retained), (initial.0 - 1, initial.1));
    let query = "SELECT v.state,m.state,m.encrypted_payload IS NULL,m.lease_until IS NULL
                 FROM aegaeon.contact_verifications v JOIN aegaeon.notification_messages m
                   ON m.environment_id=v.environment_id AND m.object_id=v.id
                   AND m.purpose='contact_verification' WHERE v.environment_id=$1 AND v.id=$2";
    let row: (String, String, bool, bool) = sqlx::query_as(query)
        .bind(env)
        .bind(pending)
        .fetch_one(pool)
        .await?;
    assert_eq!(row, ("revoked".into(), "terminal".into(), true, true));
    let row: (String, String, bool, bool) = sqlx::query_as(query)
        .bind(env)
        .bind(unrelated)
        .fetch_one(pool)
        .await?;
    assert_eq!(row, ("pending".into(), "pending".into(), false, true));
    let mut tx = pool.begin().await?;
    assert_eq!(release(&mut tx, env, user).await?, (None, false));
    tx.commit().await?;
    assert_eq!(capacity(pool, env).await?, (active, retained));
    Ok(())
}
