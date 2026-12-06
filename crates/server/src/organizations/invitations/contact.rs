//! Independent recipient address evidence for a sender-bound, hosted member invitation.
use super::*;

pub(crate) const MODE: &str = "verified_contact_v1";

pub(super) async fn matches(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
) -> Result<bool, RepositoryError> {
    let binding = &input.recipient.binding;
    if !stored.authority.verified_contact
        || stored.authority.delegated.is_none()
        || stored.authority.hosted_client_registration_id != Some(binding.client_registration_id)
    {
        return Ok(false);
    }
    // A change to either verified contact field updates the parent user's identity
    // revision in the same transaction. The shared user lock orders it with Join.
    let row = sqlx::query(
        "SELECT u.email,p.verified_delivery_address,p.email_verified
         FROM aegaeon.end_users u JOIN aegaeon.end_user_profiles p ON p.end_user_id=u.id
         WHERE u.environment_id=$1 AND u.id=$2 AND u.subject=$3 COLLATE \"C\"
           AND u.status='ACTIVE' AND u.organization_identity_revision=$4 FOR SHARE OF u",
    )
    .bind(input.scope.environment_id)
    .bind(binding.user_id)
    .bind(&binding.subject)
    .bind(input.recipient.identity_revision)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(match row {
        Some(row) => {
            let delivery: Option<String> = row.try_get("verified_delivery_address")?;
            let email: Option<String> = row.try_get("email")?;
            let verified: Option<bool> = row.try_get("email_verified")?;
            delivery
                .or_else(|| email.filter(|_| verified == Some(true)))
                .and_then(|address| recipient_address(&address).ok())
                .is_some_and(|address| address == stored.recipient)
        }
        None => false,
    })
}

fn key(id: Uuid) -> String {
    format!("{MODE}/{id}")
}

pub(super) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
) -> Result<(i64, i64), RepositoryError> {
    if !matches(tx, input, stored).await? {
        return Err(AuthorityError::Forbidden.into());
    }
    let deadline = input.recipient.expires_at.min(stored.invitation.expires_at);
    if stored.invitation.state == State::Accepted {
        // A mailed proof has a positive delivery revision. Require the original
        // unmailed decision, delivery generation and exact issuing credential.
        let bound: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM aegaeon.organization_invitation_challenges
             WHERE id=$1 AND environment_id=$2 AND domain_id=$3 AND invitation_id=$4
               AND request_key=$5 AND recipient_binding=$6 AND invitation_delivery_revision=$7
               AND delivery_revision=0 AND capability_hash IS NULL AND expires_at=$8)",
        )
        .bind(input.challenge_id)
        .bind(input.scope.environment_id)
        .bind(input.scope.domain_id)
        .bind(input.invitation_id)
        .bind(key(input.challenge_id))
        .bind(serde_json::to_value(input.recipient)?)
        .bind(stored.delivery_revision)
        .bind(deadline)
        .fetch_one(&mut **tx)
        .await?;
        if !bound {
            return Err(AuthorityError::Forbidden.into());
        }
    } else if challenges::remaining(tx, input).await? == 0 {
        return Err(AuthorityError::Exhausted.into());
    }
    Ok((input.recipient.identity_revision, deadline))
}

pub(super) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
    deadline: i64,
) -> Result<(), RepositoryError> {
    // Retain one scoped verification record with the existing snapshot graph.
    // No mail delivery is claimed, no capability is created, and a failed Join
    // rolls back the record with the membership. Preview has no durable effect.
    let result = sqlx::query(
        "INSERT INTO aegaeon.organization_invitation_challenges
        (id,environment_id,domain_id,invitation_id,invitation_delivery_revision,
         recipient_binding,request_key,issued_at,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",
    )
    .bind(input.challenge_id)
    .bind(input.scope.environment_id)
    .bind(input.scope.domain_id)
    .bind(input.invitation_id)
    .bind(stored.delivery_revision)
    .bind(serde_json::to_value(input.recipient)?)
    .bind(key(input.challenge_id))
    .bind(input.now)
    .bind(deadline)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthorityError::Conflict.into());
    }
    Ok(())
}
