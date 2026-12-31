use super::*;
use crate::organizations::request_work::Admission;

pub(crate) struct Completion<'a> {
    pub request_id: &'a str,
    pub scope: Scope,
    pub invitation: Uuid,
    pub request: Uuid,
    pub proof: &'a str,
    pub now: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CompletionResult {
    pub user_id: Uuid,
    pub subject: String,
    pub credential_id: Uuid,
    pub identity_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_security_revision: Option<i64>,
}

pub(crate) async fn complete(
    tx: &mut Transaction<'_, Postgres>,
    input: &Completion<'_>,
    password: String,
    admission: &Admission,
    runtime: Option<&delegated::Runtime<'_>>,
    creation: Option<Creation<'_>>,
) -> Result<CompletionResult, RepositoryError> {
    crate::local_credentials::validate_password(&password).map_err(|_| AuthorityError::Invalid)?;
    let pending = creation::authenticated(tx, input, runtime).await?;
    let retained = creation::retained(input, &pending, creation)?;
    let replay = if let Some(result) = &pending.result {
        Some(
            credential(
                tx,
                input.scope,
                &pending,
                result.user_id,
                result.identity_revision,
                Some((result.credential_id, result.credential_security_revision)),
            )
            .await?,
        )
    } else {
        if pending.purpose == Purpose::PasswordRecovery {
            let (id, revision) = pending.target.ok_or(AuthorityError::Forbidden)?;
            let (cred_id, cred_rev) = pending.target_credential.ok_or(AuthorityError::Forbidden)?;
            credential(
                tx,
                input.scope,
                &pending,
                id,
                revision,
                Some((cred_id, Some(cred_rev))),
            )
            .await?;
        }
        None
    };
    let password_hash = password_work(password, replay, admission).await?;
    if let Some(result) = pending.result {
        return Ok(result);
    }
    let hash = password_hash.ok_or(AuthorityError::Forbidden)?;
    let (user, credential_id, credential_security_revision) =
        persist_completed_password(tx, input.scope, &pending, retained, hash).await?;
    sqlx::query("UPDATE aegaeon.end_user_recovery_tokens SET revoked_at=now() WHERE end_user_id=$1 AND redeemed_at IS NULL AND revoked_at IS NULL")
        .bind(user).execute(&mut **tx).await?;
    let row = sqlx::query(
        "SELECT subject,organization_identity_revision FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    let result = CompletionResult {
        user_id: user,
        subject: row.try_get("subject")?,
        credential_id,
        identity_revision: row.try_get("organization_identity_revision")?,
        credential_security_revision: Some(credential_security_revision),
    };
    require((1..i64::MAX).contains(&result.identity_revision))?;
    sqlx::query(
        "UPDATE aegaeon.organization_identity_requests SET state='completed',result=$2 WHERE id=$1",
    )
    .bind(input.request)
    .bind(serde_json::to_value(&result)?)
    .execute(&mut **tx)
    .await?;
    let actor = audit::executor(
        &pending.invitation,
        input.request_id,
        "invitation identity completion",
        &serde_json::json!({"kind":"recipient_identity_proof","objectId":input.request,"deliveryRevision":pending.revision,"userId":user,"identityRevision":result.identity_revision}),
    )?;
    repo::event(tx,&pending.org,&actor,"organization.identity_completed",
        serde_json::json!({"request_id":input.request,"invitation_id":input.invitation,"purpose":pending.purpose,
            "user_id":user,"before_identity_revision":pending.target.map(|v|v.1),"identity_revision":result.identity_revision,
            "before":{"state":"pending","identityRevision":pending.target.map(|v|v.1)},"after":{"state":"completed","identityRevision":result.identity_revision}})).await?;
    Ok(result)
}

async fn persist_completed_password(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    pending: &Pending,
    retained: Option<&crate::organizations::witness::creation::Receipt>,
    hash: String,
) -> Result<(Uuid, Uuid, i64), RepositoryError> {
    match pending.purpose {
        Purpose::Registration => {
            let user = register(
                tx,
                scope,
                &pending.invitation.recipient,
                retained.ok_or(AuthorityError::Forbidden)?,
            )
            .await?;
            let (cred_id, cred_rev): (Uuid, i64) = sqlx::query_as(
                "INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES ($1,$2,'ACTIVE') RETURNING id,security_revision",
            )
            .bind(user)
            .bind(hash)
            .fetch_one(&mut **tx)
            .await?;
            Ok((user, cred_id, cred_rev))
        }
        Purpose::PasswordRecovery => {
            let user = pending.target.ok_or(AuthorityError::Forbidden)?.0;
            let (target_cred_id, target_cred_rev) =
                pending.target_credential.ok_or(AuthorityError::Forbidden)?;
            let (cred_id, cred_rev): (Uuid, i64) = sqlx::query_as(
                "UPDATE aegaeon.end_user_password_credentials
                 SET id=gen_random_uuid(),
                     security_revision=CASE WHEN security_revision=9223372036854775807 THEN 9223372036854775807 ELSE security_revision+1 END,
                     password_hash=$2,
                     status='ACTIVE',
                     revoked_by_administrator_id=NULL,
                     last_used_at=NULL,
                     updated_at=now()
                 WHERE end_user_id=$1 AND id=$3 AND security_revision=$4 AND status='ACTIVE'
                 RETURNING id,security_revision",
            )
            .bind(user)
            .bind(hash)
            .bind(target_cred_id)
            .bind(target_cred_rev)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(AuthorityError::Forbidden)?;
            Ok((user, cred_id, cred_rev))
        }
    }
}

async fn password_work(
    password: String,
    existing: Option<String>,
    admission: &Admission,
) -> Result<Option<String>, RepositoryError> {
    admission
        .blocking(move || {
            // The owned permit survives response timeout and task cancellation.
            if let Some(hash) = existing {
                // This replay verifier was generated here, with fixed Argon2 costs.
                // Refuse an altered PHC cost before allocating attacker-sized work.
                require(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$") && hash.len() <= 128)?;
                if !crate::local_credentials::verify_password(&password, &hash) {
                    return Err(AuthorityError::Conflict.into());
                }
                Ok(None)
            } else {
                crate::local_credentials::hash_password(&password)
                    .map(Some)
                    .map_err(|_| {
                        sqlx::Error::Protocol("identity password supplier unavailable".into())
                            .into()
                    })
            }
        })
        .await
        .map_err(|_| sqlx::Error::Protocol("identity password worker unavailable".into()))?
}

async fn register(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    address: &str,
    receipt: &crate::organizations::witness::creation::Receipt,
) -> Result<Uuid, RepositoryError> {
    let id = receipt.owner_id();
    let email =
        crate::contact_primitives::comparison_key(address).map_err(|_| AuthorityError::Invalid)?;
    if !crate::contact_primitives::available_to_owner(tx, scope.environment_id, id, &email).await? {
        return Err(AuthorityError::Conflict.into());
    }
    sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,email,status) VALUES ($1,$2,$3,$4,'ACTIVE')")
        .bind(id).bind(scope.environment_id).bind(receipt.subject()).bind(&email).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,email_verified,verified_delivery_address) VALUES ($1,$2,$3)")
        .bind(id).bind(email == address).bind(address).execute(&mut **tx).await?;
    Ok(id)
}

async fn credential(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    pending: &Pending,
    id: Uuid,
    revision: i64,
    expected_credential: Option<(Uuid, Option<i64>)>,
) -> Result<String, RepositoryError> {
    let row = sqlx::query("SELECT u.email,u.organization_identity_revision AS revision,p.email_verified,p.verified_delivery_address FROM aegaeon.end_users u LEFT JOIN aegaeon.end_user_profiles p ON p.end_user_id=u.id WHERE u.environment_id=$1 AND u.id=$2 AND u.status='ACTIVE' FOR UPDATE OF u")
        .bind(scope.environment_id).bind(id).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
    require(
        (1..i64::MAX).contains(&revision)
            && row.try_get::<i64, _>("revision")? == revision
            && verified_address(&row, &pending.invitation.recipient)?,
    )?;
    let row = sqlx::query("SELECT id,security_revision,password_hash FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1 AND status='ACTIVE' FOR UPDATE")
        .bind(id).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
    require(
        expected_credential.is_none_or(|(expected_id, expected_rev)| {
            row.get::<Uuid, _>("id") == expected_id
                && expected_rev.is_none_or(|rev| row.get::<i64, _>("security_revision") == rev)
        }),
    )?;
    Ok(row.try_get("password_hash")?)
}

pub(crate) async fn recheck(
    tx: &mut Transaction<'_, Postgres>,
    input: &Completion<'_>,
    runtime: Option<&delegated::Runtime<'_>>,
) -> Result<(), RepositoryError> {
    let pending = creation::authenticated(tx, input, runtime).await?;
    let result = pending.result.as_ref().ok_or(AuthorityError::Forbidden)?;
    credential(
        tx,
        input.scope,
        &pending,
        result.user_id,
        result.identity_revision,
        Some((result.credential_id, result.credential_security_revision)),
    )
    .await?;
    Ok(())
}
