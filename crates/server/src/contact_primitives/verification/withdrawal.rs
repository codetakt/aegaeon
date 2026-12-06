use super::{context, outbox, requests, RepositoryError, NOTICE, PURPOSE};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// The lifecycle handler holds the Environment enrollment lock and the deleted
/// user row. Only a verified address can fence registration of a new owner.
pub(crate) async fn release(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    user: Uuid,
) -> Result<(Option<String>, bool), RepositoryError> {
    let now = context::now(tx).await?;
    let address: Option<String> = sqlx::query_scalar(
        "UPDATE aegaeon.verified_contacts SET revoked_at=greatest(verified_at,$3)
         WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL
         RETURNING comparison_key",
    )
    .bind(environment)
    .bind(user)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;
    let pending = requests::retire(tx, environment, user, now).await?;
    // Configuration changes can revoke an unsent proof before withdrawal. A
    // notice can also target a historical address. Retire both by their owner.
    let messages: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT m.purpose,m.object_id FROM aegaeon.notification_messages m
         WHERE m.environment_id=$1 AND m.domain_id IS NULL AND m.state<>'terminal'
           AND ((m.purpose=$3 AND EXISTS (
             SELECT 1 FROM aegaeon.contact_verifications v WHERE v.environment_id=$1
               AND v.end_user_id=$2 AND v.id=m.object_id))
             OR (m.purpose=$4 AND EXISTS (
             SELECT 1 FROM aegaeon.contact_change_notices n WHERE n.environment_id=$1
               AND n.end_user_id=$2 AND n.id=m.object_id)))
         ORDER BY m.id",
    )
    .bind(environment)
    .bind(user)
    .bind(PURPOSE)
    .bind(NOTICE)
    .fetch_all(&mut **tx)
    .await?;
    let mut changed = address.is_some() || pending;
    for (purpose, id) in messages {
        changed |= outbox::supersede(tx, environment, &purpose, id, now)
            .await?
            .is_some();
    }
    Ok((address, changed))
}
