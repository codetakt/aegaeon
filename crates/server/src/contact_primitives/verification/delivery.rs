//! Current locked purpose facts, never a queue claim, authorize plaintext use.
use super::*;
use crate::organizations::notification_envelope::PrivateKeyRing;

enum PayloadAuthority {
    Challenge(Box<requests::Stored>),
    Notice(Box<messages::NoticeBinding>),
}

pub(crate) struct Authorized {
    context: MessageContext,
    key_version: String,
    ciphertext: String,
    authority: PayloadAuthority,
    admitted_at: i64,
    pub endpoint: String,
    pub lease_until: i64,
}

impl Authorized {
    // The caller must confirm the admission commit before calling this method.
    pub(crate) fn open(
        &self,
        ring: &PrivateKeyRing,
        now: i64,
    ) -> Result<Zeroizing<Vec<u8>>, RepositoryError> {
        require(now >= self.admitted_at && now < self.lease_until)?;
        let plaintext = ring
            .open(&self.key_version, &self.context, &self.ciphertext, now)
            .map_err(|_| RepositoryError::Unavailable)?;
        match &self.authority {
            PayloadAuthority::Challenge(stored) => {
                let payload: messages::ChallengePayload<'_> = serde_json::from_slice(&plaintext)?;
                payload.matches(&stored.binding, &stored.proof_hash)?;
            }
            PayloadAuthority::Notice(binding) => {
                let payload: serde_json::Value = serde_json::from_slice(&plaintext)?;
                require(
                    payload
                        == serde_json::json!({"version":3,"template":NOTICE,"templateVersion":1,
                    "messageId":binding.id,"environmentId":binding.environment,"issuer":binding.issuer,
                    "operationId":binding.operation,"address":binding.address,"changedAt":binding.completed_at,"expiresAt":binding.expires_at}),
                )?;
            }
        }
        Ok(plaintext)
    }
}

pub(crate) async fn admit_current(
    tx: &mut Transaction<'_, Postgres>,
    claim: &outbox::Claim,
    selection: Selection,
    credential_digest: &str,
    now: i64,
) -> Result<Authorized, RepositoryError> {
    require(claim.domain_id.is_none())?;
    let context = Context::environment(tx, claim.environment_id).await?;
    require(
        context.selection == selection && context.delivery.credential_sha256 == credential_digest,
    )?;
    let (expected, authority) = match claim.purpose.as_str() {
        PURPOSE => challenge(tx, &context, claim, now).await?,
        NOTICE => notice(tx, &context, claim, now).await?,
        _ => return Err(AuthorityError::Forbidden.into()),
    };
    let (key_version, ciphertext) = outbox::admit(tx, claim, &expected, selection, now).await?;
    Ok(Authorized {
        context: expected,
        key_version,
        ciphertext,
        authority,
        admitted_at: now,
        endpoint: context.delivery.endpoint,
        lease_until: claim.lease_until,
    })
}

async fn challenge(
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    claim: &outbox::Claim,
    now: i64,
) -> Result<(MessageContext, PayloadAuthority), RepositoryError> {
    require(claim.parent_id.is_none())?;
    // Discover the immutable owner, then take the same credential -> contact ->
    // operation lock order as the producer/completion path and re-read the row.
    let raw: serde_json::Value = sqlx::query_scalar(
        "SELECT binding FROM aegaeon.contact_verifications WHERE environment_id=$1 AND id=$2",
    )
    .bind(context.environment)
    .bind(claim.object_id)
    .fetch_one(&mut **tx)
    .await?;
    let binding: requests::Binding = serde_json::from_value(raw)?;
    require(
        binding.version == 2
            && !binding.authority.is_legacy_v1()
            && binding.authority.environment_id() == context.environment
            && binding.authority.issuer() == context.issuer
            && binding
                .authority
                .current_under_policy_on(
                    tx,
                    binding.authority.subject(),
                    Some(&context.local_auth_policy),
                    None,
                    true,
                )
                .await?,
    )?;
    browser::check(binding.browser.as_ref(), tx, context, &binding.authority).await?;
    let revision = requests::lock_state(tx, &binding.authority).await?;
    let stored = requests::load(
        tx,
        context.environment,
        binding.authority.end_user_id(),
        claim.object_id,
    )
    .await?
    .ok_or(AuthorityError::Forbidden)?;
    stored
        .binding
        .current(context, &binding.authority, revision, now)?;
    require(stored.state == "pending" && stored.binding.message == claim.message_id)?;
    // Waiting for the contact lock must not extend the original session's life.
    browser::check(
        stored.binding.browser.as_ref(),
        tx,
        context,
        &stored.binding.authority,
    )
    .await?;
    Ok((
        messages::challenge_context(&stored.binding, stored.payload_digest)?,
        PayloadAuthority::Challenge(Box::new(stored)),
    ))
}

async fn notice(
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    claim: &outbox::Claim,
    now: i64,
) -> Result<(MessageContext, PayloadAuthority), RepositoryError> {
    let row=sqlx::query("SELECT n.binding,n.payload_digest FROM aegaeon.contact_change_notices n JOIN aegaeon.contact_verifications r USING(environment_id,end_user_id) WHERE n.environment_id=$1 AND n.id=$2 AND r.id=n.operation_id AND r.state='consumed' AND n.operation_id=$3 FOR SHARE OF r")
        .bind(context.environment).bind(claim.object_id).bind(claim.parent_id).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
    let binding: messages::NoticeBinding = serde_json::from_value(row.try_get("binding")?)?;
    require(
        binding.version == 1
            && binding.id == claim.object_id
            && binding.id == claim.message_id
            && Some(binding.operation) == claim.parent_id
            && binding.environment == context.environment
            && binding.issuer == context.issuer
            && binding.configuration == context.configuration
            && binding.configuration_digest == context.digest
            && binding.deployment == context.selection.deployment_id()
            && binding.generation == context.selection.generation()
            && binding.completed_at <= now
            && now < binding.expires_at
            && binding.expires_at.checked_sub(binding.completed_at) == Some(NOTICE_SECONDS),
    )?;
    // Historical target address is immutable. A later password/contact change
    // does not redirect this security event or turn it into a new capability.
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM aegaeon.verified_contacts c JOIN aegaeon.contact_verifications r USING(environment_id,end_user_id) WHERE c.environment_id=$1 AND c.end_user_id=$2 AND c.id=$3 AND c.address=$4 COLLATE \"C\" AND r.id=$5 AND r.state='consumed' AND r.result_contact_id=$6 AND r.result_revision=$7 AND r.completed_at=$8)")
        .bind(context.environment).bind(binding.user).bind(binding.target_contact).bind(&binding.address).bind(binding.operation)
        .bind(binding.result_contact).bind(binding.result_revision).bind(binding.completed_at).fetch_one(&mut **tx).await?;
    require(valid)?;
    let digest: Vec<u8> = row.try_get("payload_digest")?;
    Ok((
        messages::notice_context(
            &binding,
            digest.try_into().map_err(|_| AuthorityError::Invalid)?,
        )?,
        PayloadAuthority::Notice(Box::new(binding)),
    ))
}
