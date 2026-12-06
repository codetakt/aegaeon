//! Independent recipient address evidence for a sender-bound, hosted member invitation.
use super::*;

pub(crate) const MODE: &str = "verified_contact_v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Revision {
    Profile(i64),
    Contact { id: Uuid, revision: i64 },
}

impl Revision {
    pub(super) fn validator(self) -> serde_json::Value {
        match self {
            Self::Profile(revision) => serde_json::json!({"profileVersion": revision}),
            Self::Contact { id, revision } => {
                serde_json::json!({"contactId": id, "contactRevision": revision})
            }
        }
    }

    fn key(self, decision: Uuid) -> String {
        match self {
            Self::Profile(revision) => format!("{MODE}/{decision}/{revision}"),
            Self::Contact { id, revision } => format!("{MODE}/{decision}/contact/{id}/{revision}"),
        }
    }
}

/// The caller has locked the authenticated identity. A versioned contact takes
/// precedence over the legacy, address-bound registration proof even after revocation.
pub(crate) async fn current_address(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    user: Uuid,
    subject: &str,
    issuer: &str,
) -> Result<Option<(String, Revision)>, sqlx::Error> {
    let profile: Option<(String, i64)> = sqlx::query_as(
        "SELECT verified_delivery_address,profile_version FROM aegaeon.end_user_profiles
         WHERE end_user_id=$1 AND verified_delivery_address IS NOT NULL FOR SHARE",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    let state: Option<(i64, bool)> = sqlx::query_as(
        r#"SELECT revision,(issuer=$3 COLLATE "C" AND subject=$4 COLLATE "C")
           FROM aegaeon.verified_contact_states WHERE environment_id=$1 AND end_user_id=$2 FOR SHARE"#,
    )
    .bind(environment)
    .bind(user)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await?;
    let revision = match state {
        Some((_, false)) => return Ok(None),
        None | Some((0, true)) => {
            return Ok(profile.map(|(address, v)| (address, Revision::Profile(v))))
        }
        Some((revision, true)) => revision,
    };
    let contact: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT address,id FROM aegaeon.verified_contacts
         WHERE environment_id=$1 AND end_user_id=$2 AND contact_revision=$3 AND revoked_at IS NULL FOR SHARE",
    )
    .bind(environment)
    .bind(user)
    .bind(revision)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(contact.map(|(address, id)| (address, Revision::Contact { id, revision })))
}

pub(super) async fn matching_revision(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
) -> Result<Option<Revision>, RepositoryError> {
    let binding = &input.recipient.binding;
    if !stored.authority.verified_contact
        || stored.authority.delegated.is_none()
        || stored.authority.hosted_client_registration_id != Some(binding.client_registration_id)
    {
        return Ok(None);
    }
    let contact = current_address(
        tx,
        input.scope.environment_id,
        binding.user_id,
        &binding.subject,
        &binding.issuer,
    )
    .await?;
    Ok(contact.and_then(|(address, revision)| {
        (recipient_address(&address).ok().as_deref() == Some(stored.recipient.as_str()))
            .then_some(revision)
    }))
}

pub(super) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
) -> Result<(Revision, i64), RepositoryError> {
    let revision = matching_revision(tx, input, stored)
        .await?
        .ok_or(AuthorityError::Forbidden)?;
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
        .bind(revision.key(input.challenge_id))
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
    Ok((revision, deadline))
}

pub(super) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    input: &Acceptance<'_>,
    stored: &Stored,
    deadline: i64,
    revision: Revision,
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
    .bind(revision.key(input.challenge_id))
    .bind(input.now)
    .bind(deadline)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthorityError::Conflict.into());
    }
    Ok(())
}
