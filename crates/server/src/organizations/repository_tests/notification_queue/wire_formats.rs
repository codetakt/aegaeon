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
    Prepared::seal(
        context,
        Object {
            id: object,
            parent: None,
        },
        &f.public_key,
        Zeroizing::new(b"one fixed secret proof".to_vec()),
        100,
    )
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
