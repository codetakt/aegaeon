use super::*;
use crate::organizations::repository::RepositoryError;

fn contact_message(
    f: &QueueFixture,
    object: Uuid,
    binding: Option<u8>,
) -> Result<Prepared, RepositoryError> {
    let mut context = f.context.clone();
    context.message_id = Uuid::new_v4();
    context.adapter_wire_version = binding;
    f.prepare_environment_message(context, object)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_notification_wire_formats_share_one_object_reservation(
) -> TestResult {
    let f = QueueFixture::new().await?;
    let result = async {
        let environment = f.base.env.environment_id;
        for (winner, loser) in [(None, Some(4)), (Some(4), None)] {
            let object = Uuid::new_v4();
            let original = contact_message(&f, object, winner)?;
            let duplicate = contact_message(&f, object, loser)?;
            let mut first = f.base.pool.begin().await?;
            let mut second = f.base.pool.begin().await?;
            queue::enqueue(&mut first, &original).await?;
            {
                let competing = queue::enqueue(&mut second, &duplicate);
                tokio::pin!(competing);
                assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut competing).await.is_err());
                first.commit().await?;
                match competing.await {
                    Err(RepositoryError::Storage(sqlx::Error::Database(error))) => {
                        assert_eq!(error.constraint(), Some("notification_messages_object"));
                    }
                    _ => return Err("expected duplicate logical notification object".into()),
                }
            }
            second.rollback().await?;
            let formats: Vec<i16> = sqlx::query_scalar(
                "SELECT wire_version FROM aegaeon.notification_messages WHERE environment_id=$1 AND object_id=$2",
            ).bind(environment).bind(object).fetch_all(&f.base.pool).await?;
            assert_eq!(formats, [if winner.is_some() {4} else {3}]);
        }
        let counts: (i32, i32) = sqlx::query_as(
            "SELECT active_messages,retained_messages FROM aegaeon.notification_queue_capacity WHERE environment_id=$1"
        ).bind(environment).fetch_one(&f.base.pool).await?;
        assert_eq!(counts,(2,2));
        Ok(())
    }.await;
    f.base.cleanup(result).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_notification_wire_formats_share_the_last_active_slot(
) -> TestResult {
    for (winner, loser) in [(None, Some(4)), (Some(4), None)] {
        let f = QueueFixture::new().await?;
        let result = last_active_slot(&f, winner, loser).await;
        f.base.cleanup(result).await?;
    }
    Ok(())
}

async fn last_active_slot(f: &QueueFixture, winner: Option<u8>, loser: Option<u8>) -> TestResult {
    use crate::organizations::notification_outbox::test_backlog::{seed_backlog, Backlog};
    use crate::organizations::AuthorityError;
    use std::time::Duration;

    let environment = f.base.env.environment_id;
    seed_backlog(
        &f.base.pool,
        environment,
        f.selection,
        Backlog::ContactVerification,
        (9_999, 9_999),
        f.context.expires_at,
    )
    .await?;
    let original = contact_message(f, Uuid::new_v4(), winner)?;
    let competing = contact_message(f, Uuid::new_v4(), loser)?;
    let mut first = f.base.pool.begin().await?;
    let mut second = f.base.pool.begin().await?;
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *first)
        .await?;
    let waiter: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *second)
        .await?;
    queue::enqueue(&mut first, &original).await?;
    {
        let insert = queue::enqueue(&mut second, &competing);
        tokio::pin!(insert);
        let lock_wait = async {
            loop {
                let blocked: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(holder)
                    .bind(waiter)
                    .fetch_one(&f.base.pool)
                    .await?;
                if blocked {
                    return Ok::<_, sqlx::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = &mut insert => return Err("second producer finished before the first committed".into()),
            observed = tokio::time::timeout(Duration::from_secs(5), lock_wait) => observed??,
        }
        first.commit().await?;
        assert!(matches!(
            insert.await,
            Err(RepositoryError::Authority(AuthorityError::Exhausted))
        ));
    }
    second.rollback().await?;
    let stored: Vec<(Uuid, i16)> = sqlx::query_as(
        "SELECT id, wire_version FROM aegaeon.notification_messages WHERE environment_id=$1 AND id IN ($2,$3)"
    ).bind(environment).bind(original.message_id()).bind(competing.message_id()).fetch_all(&f.base.pool).await?;
    assert_eq!(
        stored,
        [(original.message_id(), if winner.is_some() { 4 } else { 3 })]
    );
    let counts: (i32, i32, i32, i32, i64) = sqlx::query_as(
        "SELECT active_messages, retained_messages, public_active_messages, public_retained_messages,
          (SELECT count(*) FROM aegaeon.notification_messages WHERE environment_id=$1 AND state='pending')
         FROM aegaeon.notification_queue_capacity WHERE environment_id=$1"
    ).bind(environment).fetch_one(&f.base.pool).await?;
    assert_eq!(counts, (10_000, 10_000, 0, 0, 10_000));
    Ok(())
}
