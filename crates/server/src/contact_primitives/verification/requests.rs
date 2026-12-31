use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserBinding>,
    pub id: Uuid,
    pub message: Uuid,
    pub authority: LocalCredentialAuthority,
    pub configuration: Uuid,
    pub configuration_digest: [u8; 32],
    pub deployment: Uuid,
    pub generation: Uuid,
    pub revision: i64,
    pub address: String,
    pub created_at: i64,
    pub expires_at: i64,
}

impl Binding {
    pub(super) fn digest(&self) -> Result<[u8; 32], RepositoryError> {
        Ok(sha256_digest(&serde_json::to_vec(self)?))
    }
    pub(super) fn current(
        &self,
        context: &Context,
        authority: &LocalCredentialAuthority,
        revision: i64,
        now: i64,
    ) -> Result<(), RepositoryError> {
        require(
            self.version == 2
                && !self.authority.is_legacy_v1()
                && !self.id.is_nil()
                && !self.message.is_nil()
                && self.authority == *authority
                && self.configuration == context.configuration
                && self.configuration_digest == context.digest
                && self.deployment == context.selection.deployment_id()
                && self.generation == context.selection.generation()
                && self.revision == revision
                && self.created_at <= now
                && now < self.expires_at
                && self.expires_at.checked_sub(self.created_at)
                    == Some(i64::from(context.policy.proof_ttl_seconds))
                && super::super::delivery_address(&self.address).as_ref() == Ok(&self.address),
        )
    }
}

pub(super) struct Stored {
    pub binding: Binding,
    pub proof_hash: Vec<u8>,
    pub payload_digest: [u8; 32],
    pub state: String,
}

pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    user: Uuid,
    id: Uuid,
) -> Result<Option<Stored>, RepositoryError> {
    let row = sqlx::query("SELECT binding,proof_hash,payload_digest,state FROM aegaeon.contact_verifications WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 FOR UPDATE")
        .bind(environment).bind(user).bind(id).fetch_optional(&mut **tx).await?;
    row.map(|row| {
        let binding: Binding = serde_json::from_value(row.try_get("binding")?)?;
        require(
            binding.id == id
                && binding.authority.environment_id() == environment
                && binding.authority.end_user_id() == user,
        )?;
        let digest: Vec<u8> = row.try_get("payload_digest")?;
        Ok(Stored {
            binding,
            proof_hash: row.try_get("proof_hash")?,
            payload_digest: digest.try_into().map_err(|_| AuthorityError::Invalid)?,
            state: row.try_get("state")?,
        })
    })
    .transpose()
}

pub(super) async fn lock_state(
    tx: &mut Transaction<'_, Postgres>,
    authority: &LocalCredentialAuthority,
) -> Result<i64, RepositoryError> {
    sqlx::query("INSERT INTO aegaeon.verified_contact_states(environment_id,end_user_id,issuer,subject,revision) VALUES($1,$2,$3,$4,0) ON CONFLICT DO NOTHING")
        .bind(authority.environment_id()).bind(authority.end_user_id()).bind(authority.issuer()).bind(authority.subject()).execute(&mut **tx).await?;
    let row = sqlx::query("SELECT issuer,subject,revision FROM aegaeon.verified_contact_states WHERE environment_id=$1 AND end_user_id=$2 FOR UPDATE")
        .bind(authority.environment_id()).bind(authority.end_user_id()).fetch_one(&mut **tx).await?;
    require(
        row.try_get::<String, _>("issuer")? == authority.issuer()
            && row.try_get::<String, _>("subject")? == authority.subject(),
    )?;
    Ok(row.try_get("revision")?)
}

pub(super) async fn retire(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    user: Uuid,
    now: i64,
) -> Result<bool, RepositoryError> {
    let ids: Vec<Uuid> = sqlx::query_scalar("UPDATE aegaeon.contact_verifications SET state='revoked' WHERE environment_id=$1 AND end_user_id=$2 AND state='pending' RETURNING id")
        .bind(environment).bind(user).fetch_all(&mut **tx).await?;
    let changed = !ids.is_empty();
    for id in ids {
        outbox::supersede(tx, environment, PURPOSE, id, now).await?;
    }
    Ok(changed)
}

pub(super) async fn begin(
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    fresh: &FreshLocalAuthentication,
    browser: Option<&BrowserBinding>,
    address: &str,
    id: Uuid,
) -> Result<Challenge, RepositoryError> {
    let authority = fresh.authority();
    let revision = lock_state(tx, authority).await?;
    let now = context::now(tx).await?;
    if let Some(stored) = load(tx, context.environment, authority.end_user_id(), id).await? {
        stored.binding.current(context, authority, revision, now)?;
        require(
            stored.state == "pending"
                && stored.binding.address == address
                && stored.binding.browser.as_ref() == browser,
        )?;
        return Ok(Challenge {
            id,
            expires_at: stored.binding.expires_at,
        });
    }
    let expires_at = now
        .checked_add(i64::from(context.policy.proof_ttl_seconds))
        .ok_or(AuthorityError::Invalid)?;
    // A confirmation can arrive in any second before expiry. It seals an
    // old/new contact notice with the same configuration and opening key.
    let key = context
        .delivery
        .encryption
        .as_ref()
        .ok_or(RepositoryError::Unavailable)?;
    let latest_notice_expiry = (expires_at - 1)
        .checked_add(NOTICE_SECONDS)
        .ok_or(AuthorityError::Invalid)?;
    if expires_at > key.seal_until || latest_notice_expiry > key.open_until {
        return Err(RepositoryError::Unavailable);
    }
    // Authenticated per-owner state only, with finite sending and retained-row
    // limits. Public recovery needs its own non-enumerating budgets.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.contact_verifications WHERE environment_id=$1 AND end_user_id=$2")
        .bind(context.environment).bind(authority.end_user_id()).fetch_one(&mut **tx).await?;
    if count >= 512 {
        return Err(AuthorityError::Exhausted.into());
    }
    let budget = sqlx::query("UPDATE aegaeon.verified_contact_states SET issuance_window=CASE WHEN issuance_window<=$3-3600 THEN $3 ELSE issuance_window END,issuance_count=CASE WHEN issuance_window<=$3-3600 THEN 1 ELSE issuance_count+1 END WHERE environment_id=$1 AND end_user_id=$2 AND (issuance_window<=$3-3600 OR issuance_count<5)")
        .bind(context.environment).bind(authority.end_user_id()).bind(now).execute(&mut **tx).await?;
    if budget.rows_affected() != 1 {
        return Err(AuthorityError::Exhausted.into());
    }
    let binding = Binding {
        version: 2,
        browser: browser.cloned(),
        id,
        message: Uuid::new_v4(),
        authority: authority.clone(),
        configuration: context.configuration,
        configuration_digest: context.digest,
        deployment: context.selection.deployment_id(),
        generation: context.selection.generation(),
        revision,
        address: address.to_owned(),
        created_at: now,
        expires_at,
    };
    let (secret, proof_hash) = proof::generate(&binding.digest()?)?;
    let (prepared, payload_digest) = messages::challenge(context, &binding, &secret, now)?;
    retire(tx, context.environment, authority.end_user_id(), now).await?;
    sqlx::query("INSERT INTO aegaeon.contact_verifications(environment_id,end_user_id,id,binding,proof_hash,payload_digest) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(context.environment).bind(authority.end_user_id()).bind(id).bind(serde_json::to_value(&binding)?)
        .bind(proof_hash.as_slice()).bind(payload_digest.as_slice()).execute(&mut **tx).await?;
    outbox::enqueue(tx, &prepared).await?;
    context
        .audit(
            tx,
            authority.end_user_id(),
            id,
            "contact_verification_requested",
            revision,
        )
        .await?;
    Ok(Challenge { id, expires_at })
}
