use super::*;

pub(super) fn challenge_context(
    binding: &requests::Binding,
    payload_digest: [u8; 32],
) -> Result<MessageContext, RepositoryError> {
    Ok(MessageContext {
        message_id: binding.message,
        deployment_id: binding.deployment,
        runtime_generation: binding.generation,
        scope: Scope::Environment {
            environment_id: binding.authority.environment_id(),
        },
        organization_generation: Revision::NotApplicable,
        purpose: PURPOSE.into(),
        template: PURPOSE.into(),
        template_version: 1,
        adapter_wire_version: None,
        expires_at: binding.expires_at,
        authority_revision: Revision::Value(binding.authority.identity_revision()),
        contact_revision: Revision::Value(binding.revision),
        configuration_revision: Revision::NotApplicable,
        authority_binding: binding.digest()?,
        destination_binding: sha256_digest(binding.address.as_bytes()),
        payload_digest,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct ChallengePayload<'a> {
    version: u8,
    template: &'a str,
    template_version: u8,
    message_id: Uuid,
    environment_id: Uuid,
    issuer: &'a str,
    operation_id: Uuid,
    address: &'a str,
    pub(super) proof: &'a str,
    expires_at: i64,
}

impl ChallengePayload<'_> {
    pub(super) fn matches(
        &self,
        binding: &requests::Binding,
        proof_hash: &[u8],
    ) -> Result<(), RepositoryError> {
        require(
            self.version == 3
                && self.template == PURPOSE
                && self.template_version == 1
                && self.message_id == binding.message
                && self.environment_id == binding.authority.environment_id()
                && self.issuer == binding.authority.issuer()
                && self.operation_id == binding.id
                && self.address == binding.address
                && self.expires_at == binding.expires_at
                && proof::matches(&binding.digest()?, proof_hash, self.proof),
        )
    }
}

pub(super) fn challenge(
    context: &Context,
    binding: &requests::Binding,
    secret: &str,
    now: i64,
) -> Result<(outbox::Prepared, [u8; 32]), RepositoryError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(&ChallengePayload {
        version: 3,
        template: PURPOSE,
        template_version: 1,
        message_id: binding.message,
        environment_id: context.environment,
        issuer: &context.issuer,
        operation_id: binding.id,
        address: &binding.address,
        proof: secret,
        expires_at: binding.expires_at,
    })?);
    let digest = sha256_digest(&plaintext);
    let prepared = outbox::Prepared::seal(
        challenge_context(binding, digest)?,
        outbox::Object {
            id: binding.id,
            parent: None,
        },
        &context.key,
        plaintext,
        now,
    )?;
    Ok((prepared, digest))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoticeBinding {
    pub version: u8,
    pub id: Uuid,
    pub operation: Uuid,
    pub environment: Uuid,
    pub user: Uuid,
    pub issuer: String,
    pub target_contact: Uuid,
    pub address: String,
    pub result_contact: Uuid,
    pub result_revision: i64,
    pub configuration: Uuid,
    pub configuration_digest: [u8; 32],
    pub deployment: Uuid,
    pub generation: Uuid,
    pub completed_at: i64,
    pub expires_at: i64,
}

pub(super) fn notice_context(
    binding: &NoticeBinding,
    digest: [u8; 32],
) -> Result<MessageContext, RepositoryError> {
    Ok(MessageContext {
        message_id: binding.id,
        deployment_id: binding.deployment,
        runtime_generation: binding.generation,
        scope: Scope::Environment {
            environment_id: binding.environment,
        },
        organization_generation: Revision::NotApplicable,
        purpose: NOTICE.into(),
        template: NOTICE.into(),
        template_version: 1,
        adapter_wire_version: None,
        expires_at: binding.expires_at,
        authority_revision: Revision::NotApplicable,
        contact_revision: Revision::Value(binding.result_revision),
        configuration_revision: Revision::NotApplicable,
        authority_binding: sha256_digest(&serde_json::to_vec(binding)?),
        destination_binding: sha256_digest(binding.address.as_bytes()),
        payload_digest: digest,
    })
}

pub(super) async fn notice(
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    request: &requests::Binding,
    target: Uuid,
    address: &str,
    result: &Completion,
    now: i64,
) -> Result<(), RepositoryError> {
    let binding = NoticeBinding {
        version: 1,
        id: Uuid::new_v4(),
        operation: request.id,
        environment: context.environment,
        user: request.authority.end_user_id(),
        issuer: context.issuer.clone(),
        target_contact: target,
        address: address.to_owned(),
        result_contact: result.contact_id,
        result_revision: result.revision,
        configuration: context.configuration,
        configuration_digest: context.digest,
        deployment: context.selection.deployment_id(),
        generation: context.selection.generation(),
        completed_at: now,
        expires_at: now
            .checked_add(NOTICE_SECONDS)
            .ok_or(AuthorityError::Invalid)?,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(
        &serde_json::json!({"version":3,"template":NOTICE,"templateVersion":1,
        "messageId":binding.id,"environmentId":binding.environment,"issuer":binding.issuer,"operationId":binding.operation,
        "address":binding.address,"changedAt":now,"expiresAt":binding.expires_at}),
    )?);
    let digest = sha256_digest(&plaintext);
    let prepared = outbox::Prepared::seal(
        notice_context(&binding, digest)?,
        outbox::Object {
            id: binding.id,
            parent: Some(request.id),
        },
        &context.key,
        plaintext,
        now,
    )?;
    sqlx::query("INSERT INTO aegaeon.contact_change_notices(environment_id,end_user_id,id,operation_id,binding,payload_digest) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(context.environment).bind(binding.user).bind(binding.id).bind(binding.operation).bind(serde_json::to_value(&binding)?)
        .bind(digest.as_slice()).execute(&mut **tx).await?;
    outbox::enqueue(tx, &prepared).await
}
