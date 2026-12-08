use super::*;
use crate::organizations::{repository::RepositoryError, AuthorityError};

fn prepare(f: &QueueFixture, purpose: &str) -> Result<Prepared, RepositoryError> {
    let mut context = f.context.clone();
    context.message_id = Uuid::new_v4();
    context.purpose = purpose.to_owned();
    context.template = purpose.to_owned();
    if matches!(purpose, "public_registration" | "password_recovery") {
        context.adapter_wire_version = Some(4);
    }
    Prepared::seal(
        context,
        Object {
            id: Uuid::new_v4(),
            parent: None,
        },
        &f.public_key,
        Zeroizing::new(b"one fixed secret proof".to_vec()),
        100,
    )
}

async fn counters(f: &QueueFixture) -> Result<(i32, i32, i32, i32), sqlx::Error> {
    sqlx::query_as(
        "SELECT active_messages, retained_messages, public_active_messages, public_retained_messages
         FROM aegaeon.notification_queue_capacity WHERE environment_id=$1",
    )
    .bind(f.base.env.environment_id)
    .fetch_one(&f.base.pool)
    .await
}

pub(super) async fn seed(f: &QueueFixture, count: i32, terminal: bool) -> TestResult {
    queue::test_backlog::seed_public_backlog(
        &f.base.pool,
        f.base.env.environment_id,
        f.selection,
        if terminal { 0 } else { count },
        count,
        f.context.expires_at,
    )
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_notification_public_active_last_slot_is_serialized(
) -> TestResult {
    let f = QueueFixture::new().await?;
    let result = async {
        seed(&f, 1_999, false).await?;
        let signup = prepare(&f, "public_registration")?;
        let recovery = prepare(&f, "password_recovery")?;
        let mut first = f.base.pool.begin().await?;
        let mut second = f.base.pool.begin().await?;
        queue::enqueue(&mut first, &signup).await?;
        {
            let competing = queue::enqueue(&mut second, &recovery);
            tokio::pin!(competing);
            let blocked =
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut competing).await;
            assert!(blocked.is_err());
            first.commit().await?;
            assert!(matches!(
                competing.await,
                Err(RepositoryError::Authority(AuthorityError::Exhausted))
            ));
        }
        second.rollback().await?;
        f.enqueue().await?; // Authenticated contact verification uses physical capacity.
        assert_eq!(counters(&f).await?, (2_001, 2_001, 2_000, 2_000));
        Ok(())
    }
    .await;
    f.base.cleanup(result).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_notification_public_retained_limit_and_collection() -> TestResult
{
    let f = QueueFixture::new().await?;
    let result = async {
        seed(&f, 20_000, true).await?;
        let signup = prepare(&f, "public_registration")?;
        let mut tx = f.base.pool.begin().await?;
        assert!(matches!(
            queue::enqueue(&mut tx, &signup).await,
            Err(RepositoryError::Authority(AuthorityError::Exhausted))
        ));
        queue::enqueue(&mut tx, &prepare(&f, "contact_changed")?).await?;
        let at = 4000 + queue::RETENTION_SECONDS;
        assert_eq!(
            queue::collect_retained(&mut tx, f.base.env.environment_id, 1, at).await?,
            1
        );
        queue::enqueue(&mut tx, &signup).await?;
        tx.commit().await?;
        assert_eq!(counters(&f).await?, (2, 20_001, 1, 20_000));
        Ok(())
    }
    .await;
    f.base.cleanup(result).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_notification_public_retirement_and_rollback() -> TestResult {
    let f = QueueFixture::new().await?;
    let result = async {
        let env = f.base.env.environment_id;
        let signup = prepare(&f, "public_registration")?;
        let mut tx = f.base.pool.begin().await?;
        queue::enqueue(&mut tx, &signup).await?;
        queue::enqueue(&mut tx, &f.prepared).await?;
        tx.commit().await?;
        assert_eq!(counters(&f).await?, (2, 2, 1, 1));
        let expiry = f.context.expires_at;
        let mut tx = f.base.pool.begin().await?;
        assert_eq!(
            queue::retire_ineligible(&mut tx, env, f.selection, 2, expiry)
                .await?
                .expired,
            2
        );
        tx.rollback().await?;
        assert_eq!(counters(&f).await?, (2, 2, 1, 1));
        let mut tx = f.base.pool.begin().await?;
        assert_eq!(
            queue::retire_ineligible(&mut tx, env, f.selection, 2, expiry)
                .await?
                .expired,
            2
        );
        tx.commit().await?;
        assert_eq!(counters(&f).await?, (0, 2, 0, 1));
        let mut tx = f.base.pool.begin().await?;
        assert_eq!(
            queue::collect_retained(&mut tx, env, 2, expiry + queue::RETENTION_SECONDS).await?,
            2
        );
        tx.commit().await?;
        assert_eq!(counters(&f).await?, (0, 0, 0, 0));
        Ok(())
    }
    .await;
    f.base.cleanup(result).await
}
