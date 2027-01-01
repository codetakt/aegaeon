//! Invitation-bound identity creation and password recovery. No session or
//! membership is created here; the caller owns authenticated delivery and CSRF.
use super::*;
use crate::organizations::operators::mutations::identity_policy;

mod completion;
mod creation;
pub(super) mod durable;
pub(crate) use creation::{prepare_completion, Creation, Preparation};
pub(crate) mod delivery;
pub(crate) use completion::recheck as recheck_completion;
pub(crate) use completion::{complete, Completion, CompletionResult};

pub(crate) const MAX_REQUESTS_PER_ENVIRONMENT: i64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum Purpose {
    Registration,
    PasswordRecovery,
}
impl Purpose {
    fn capability(self) -> cap::Purpose {
        match self {
            Self::Registration => cap::Purpose::IdentityRegistration,
            Self::PasswordRecovery => cap::Purpose::IdentityRecovery,
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::PasswordRecovery => "password_recovery",
        }
    }
}

pub(crate) struct Request<'a> {
    pub request_id: &'a str,
    pub scope: Scope,
    pub invitation: Uuid,
    pub capability: &'a str,
    pub purpose: Purpose,
    pub login_identifier: Option<&'a str>,
    pub use_invitation_address: bool,
    pub key: &'a str,
    pub now: i64,
}

struct Pending {
    id: Uuid,
    invitation: Stored,
    org: Organization,
    purpose: Purpose,
    target: Option<(Uuid, i64)>,
    target_credential: Option<(Uuid, i64)>,
    expires: i64,
    result: Option<CompletionResult>,
    revision: i64,
    policy_revision: i64,
    delivered_at: Option<i64>,
    outcome: String,
    hash: Option<Vec<u8>>,
}

async fn lock(tx: &mut Transaction<'_, Postgres>, scope: Scope) -> Result<(), RepositoryError> {
    scope.validate()?;
    identity_policy::lock_environment(tx, scope.environment_id).await?;
    Ok(())
}

async fn policy(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    purpose: Purpose,
) -> Result<i64, RepositoryError> {
    let configuration = identity_policy::read_locked(tx, scope.environment_id).await?;
    let policy = configuration.policy.ok_or(AuthorityError::Forbidden)?;
    require(
        configuration.revision < i64::MAX
            && match purpose {
                Purpose::Registration => policy.registration,
                Purpose::PasswordRecovery => policy.password_recovery,
            },
    )?;
    Ok(configuration.revision)
}

pub(crate) async fn request(
    tx: &mut Transaction<'_, Postgres>,
    input: &Request<'_>,
    runtime: Option<&delegated::Runtime<'_>>,
) -> Result<Uuid, RepositoryError> {
    request_key(input.key)?;
    validate_identifier(
        input.purpose,
        input.login_identifier,
        input.use_invitation_address,
    )?;
    lock(tx, input.scope).await?;
    let stored = load(tx, input.scope, input.invitation).await?;
    let org = current_with_runtime(tx, input.scope, &stored, input.now, runtime).await?;
    require(
        stored.invitation.state == State::Pending
            && matches_secret(
                input.scope,
                input.invitation,
                stored.delivery_revision,
                cap::Purpose::Invitation,
                stored.hash.as_deref(),
                input.capability,
            ),
    )?;
    let policy_revision = policy(tx, input.scope, input.purpose).await?;
    // A request without a configured delivery supplier would create unusable authority.
    require(
        delivery_channel(tx, input.scope, &stored.authority)
            .await?
            .channel
            .is_some(),
    )?;
    let digest = request_digest(
        tx,
        input.scope.environment_id,
        &stored.recipient,
        input.purpose,
        input.login_identifier,
        stored.delivery_revision,
        policy_revision,
    )
    .await?;
    let old = sqlx::query("SELECT id,request_digest,expires_at FROM aegaeon.organization_identity_requests WHERE environment_id=$1 AND domain_id=$2 AND invitation_id=$3 AND request_key=$4")
        .bind(input.scope.environment_id).bind(input.scope.domain_id).bind(input.invitation).bind(input.key).fetch_optional(&mut **tx).await?;
    if let Some(old) = old {
        if old.try_get::<Vec<u8>, _>("request_digest")? != digest {
            return Err(AuthorityError::Conflict.into());
        }
        require(input.now < old.try_get::<i64, _>("expires_at")?)?;
        return Ok(old.try_get("id")?);
    }
    capacity(tx, input.scope, input.invitation).await?;
    let (target, target_credential) = match input.purpose {
        Purpose::Registration => (None, None),
        Purpose::PasswordRecovery => {
            let identifier = input.login_identifier.unwrap_or(&stored.recipient);
            match find_target(tx, input.scope, identifier, &stored.recipient).await? {
                Some((user_id, revision, cred_id, cred_rev)) => {
                    (Some((user_id, revision)), Some((cred_id, cred_rev)))
                }
                None => (None, None),
            }
        }
    };
    let id = Uuid::new_v4();
    let expires = input
        .now
        .checked_add(cap::IDENTITY_PROOF_SECONDS)
        .ok_or(AuthorityError::Exhausted)?
        .min(stored.invitation.expires_at);
    sqlx::query("INSERT INTO aegaeon.organization_identity_requests(id,environment_id,domain_id,invitation_id,invitation_delivery_revision,policy_revision,purpose,request_key,request_digest,target_user_id,target_identity_revision,target_credential_id,target_credential_revision,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)")
        .bind(id).bind(input.scope.environment_id).bind(input.scope.domain_id).bind(input.invitation)
        .bind(stored.delivery_revision).bind(policy_revision).bind(input.purpose.key()).bind(input.key).bind(digest.as_slice())
        .bind(target.map(|v|v.0)).bind(target.map(|v|v.1)).bind(target_credential.map(|v|v.0)).bind(target_credential.map(|v|v.1)).bind(input.now).bind(expires).execute(&mut **tx).await?;
    let actor = audit::executor(
        &stored,
        input.request_id,
        "invitation identity request",
        &serde_json::json!({"kind":"invitation_capability","objectId":input.invitation,"deliveryRevision":stored.delivery_revision,"policyRevision":policy_revision}),
    )?;
    repo::event(tx,&org,&actor,"organization.identity_requested",
        serde_json::json!({"invitation_id":input.invitation,"request_id":id,"purpose":input.purpose,"policy_revision":policy_revision,"before":null,"after":{"state":"pending","deliveryRevision":0}})).await?;
    durable::enqueue(tx, input, id, runtime).await?;
    Ok(id)
}

async fn request_digest(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    address: &str,
    purpose: Purpose,
    identifier: Option<&str>,
    invitation_revision: i64,
    policy_revision: i64,
) -> Result<[u8; 32], RepositoryError> {
    let mut binding = serde_json::json!({
        "purpose":purpose,"identifier":identifier,
        "invitation_revision":invitation_revision,"policy_revision":policy_revision,
    });
    if purpose == Purpose::Registration {
        if let Some(generation) =
            crate::local_credentials::registration_generation::current(tx, environment, address)
                .await?
        {
            binding["address_generation"] = serde_json::json!(generation);
        }
    }
    Ok(aegaeon_crypto::hash::sha256_digest(&serde_json::to_vec(
        &binding,
    )?))
}

fn validate_identifier(
    purpose: Purpose,
    identifier: Option<&str>,
    use_invitation_address: bool,
) -> Result<(), AuthorityError> {
    require(match (purpose, identifier, use_invitation_address) {
        (Purpose::Registration, None, false) | (Purpose::PasswordRecovery, None, true) => true,
        (Purpose::PasswordRecovery, Some(value), false) => {
            !value.is_empty()
                && value.len() <= 255
                && value.trim() == value
                && !value.chars().any(char::is_control)
        }
        _ => false,
    })
}

async fn capacity(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    invitation: Uuid,
) -> Result<(), RepositoryError> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM (SELECT 1 FROM aegaeon.organization_identity_requests WHERE environment_id=$1 LIMIT $2) bounded")
        .bind(scope.environment_id).bind(MAX_REQUESTS_PER_ENVIRONMENT).fetch_one(&mut **tx).await?;
    let per_invitation: i64 = sqlx::query_scalar("SELECT count(*) FROM (SELECT 1 FROM aegaeon.organization_identity_requests WHERE invitation_id=$1 LIMIT 5) bounded")
        .bind(invitation).fetch_one(&mut **tx).await?;
    if count >= MAX_REQUESTS_PER_ENVIRONMENT || per_invitation >= 5 {
        return Err(AuthorityError::Exhausted.into());
    }
    Ok(())
}

async fn find_target(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    identifier: &str,
    address: &str,
) -> Result<Option<(Uuid, i64, Uuid, i64)>, RepositoryError> {
    // Match ordinary password login before considering mailbox ownership, so
    // ambiguity is refused instead of choosing whichever account has a proof.
    let rows = sqlx::query(r#"SELECT u.id,u.organization_identity_revision AS revision,c.id AS credential_id,c.security_revision AS credential_security_revision,u.email,p.email_verified,p.verified_delivery_address
        FROM aegaeon.end_users u
        JOIN aegaeon.end_user_password_credentials c ON c.end_user_id=u.id AND c.status='ACTIVE'
        LEFT JOIN aegaeon.end_user_profiles p ON p.end_user_id=u.id
        WHERE u.environment_id=$1 AND u.status='ACTIVE'
          AND (($3 AND lower(u.email COLLATE "C")=lower($2 COLLATE "C"))
               OR (NOT $3 AND u.subject=$2 COLLATE "C"))
        ORDER BY u.id LIMIT 2 FOR SHARE OF u,c"#)
        .bind(scope.environment_id).bind(identifier).bind(identifier.contains('@')).fetch_all(&mut **tx).await?;
    if rows.len() != 1 {
        return Ok(None);
    }
    let row = &rows[0];
    let revision: i64 = row.try_get("revision")?;
    let credential_id: Uuid = row.try_get("credential_id")?;
    let credential_security_revision: i64 = row.try_get("credential_security_revision")?;
    Ok((verified_address(row, address)?
        && (1..i64::MAX).contains(&revision)
        && !credential_id.is_nil()
        && credential_security_revision >= 1)
        .then(|| {
            (
                row.get("id"),
                revision,
                credential_id,
                credential_security_revision,
            )
        }))
}

fn verified_address(row: &sqlx::postgres::PgRow, address: &str) -> Result<bool, sqlx::Error> {
    let exact: Option<String> = row.try_get("verified_delivery_address")?;
    Ok(exact.as_deref() == Some(address)
        || (exact.is_none()
            && row.try_get::<Option<bool>, _>("email_verified")? == Some(true)
            && row.try_get::<Option<String>, _>("email")?.as_deref() == Some(address)))
}

async fn pending(
    tx: &mut Transaction<'_, Postgres>,
    scope: Scope,
    invitation: Uuid,
    id: Uuid,
    now: i64,
    runtime: Option<&delegated::Runtime<'_>>,
) -> Result<Pending, RepositoryError> {
    lock(tx, scope).await?;
    let stored = load(tx, scope, invitation).await?;
    let org = current_with_runtime(tx, scope, &stored, now, runtime).await?;
    require(stored.invitation.state == State::Pending)?;
    let row = sqlx::query("SELECT * FROM aegaeon.organization_identity_requests WHERE environment_id=$1 AND domain_id=$2 AND invitation_id=$3 AND id=$4 FOR UPDATE")
        .bind(scope.environment_id).bind(scope.domain_id).bind(invitation).bind(id).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
    let purpose: Purpose =
        serde_json::from_value(serde_json::json!(row.try_get::<String, _>("purpose")?))?;
    let expires = row.try_get("expires_at")?;
    require(
        policy(tx, scope, purpose).await? == row.try_get::<i64, _>("policy_revision")?
            && stored.delivery_revision == row.try_get::<i64, _>("invitation_delivery_revision")?
            && cap::is_live(
                purpose.capability(),
                row.try_get("issued_at")?,
                expires,
                now,
            ),
    )?;
    if purpose == Purpose::Registration {
        let expected = request_digest(
            tx,
            scope.environment_id,
            &stored.recipient,
            purpose,
            None,
            stored.delivery_revision,
            row.try_get("policy_revision")?,
        )
        .await?;
        require(row.try_get::<Vec<u8>, _>("request_digest")? == expected)?;
    }
    let result: Option<CompletionResult> = row
        .try_get::<Option<serde_json::Value>, _>("result")?
        .map(serde_json::from_value)
        .transpose()?;
    require((row.try_get::<String, _>("state")? == "completed") == result.is_some())?;
    let target_user: Option<Uuid> = row.try_get("target_user_id")?;
    let target_revision: Option<i64> = row.try_get("target_identity_revision")?;
    let target_credential_id: Option<Uuid> = row.try_get("target_credential_id")?;
    let target_credential_revision: Option<i64> = row.try_get("target_credential_revision")?;
    let has_target_user = target_user.is_some();
    let has_target_credential = target_credential_id.is_some();
    require(has_target_user == target_revision.is_some())?;
    require(has_target_credential == target_credential_revision.is_some())?;
    require(!has_target_credential || has_target_user)?;
    if result.is_none() && target_user.is_some() && target_credential_id.is_none() {
        return Err(AuthorityError::Forbidden.into());
    }
    Ok(Pending {
        id,
        invitation: stored,
        org,
        purpose,
        expires,
        result,
        target: target_user.zip(target_revision),
        target_credential: target_credential_id.zip(target_credential_revision),
        revision: row.try_get("delivery_revision")?,
        policy_revision: row.try_get("policy_revision")?,
        delivered_at: row.try_get("delivered_at")?,
        outcome: row.try_get("delivery_outcome")?,
        hash: row.try_get("capability_hash")?,
    })
}

#[cfg(test)]
mod tests {
    use super::{validate_identifier, Purpose::*};

    #[test]
    fn only_hosted_recovery_can_use_the_invitation_address() {
        assert!(validate_identifier(Registration, None, false).is_ok());
        assert!(validate_identifier(PasswordRecovery, None, true).is_ok());
        assert!(validate_identifier(PasswordRecovery, None, false).is_err());
        assert!(validate_identifier(Registration, None, true).is_err());
        assert!(validate_identifier(PasswordRecovery, Some("local-user"), false).is_ok());
        assert!(validate_identifier(PasswordRecovery, Some("local-user"), true).is_err());
        assert!(validate_identifier(Registration, Some("local-user"), false).is_err());
        for invalid in ["", " login", "login\n", &"名".repeat(86)] {
            assert!(validate_identifier(PasswordRecovery, Some(invalid), false).is_err());
        }
    }
}
