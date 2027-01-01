use super::*;

pub(super) async fn complete(
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    fresh: &FreshLocalAuthentication,
    browser: Option<&BrowserBinding>,
    id: Uuid,
    presented: &str,
) -> Result<Completion, RepositoryError> {
    let authority = fresh.authority();
    // Serialize replacement of the first address-bound profile proof with an
    // invitation using that proof, including when its contact state is still absent.
    sqlx::query("SELECT end_user_id FROM aegaeon.end_user_profiles WHERE end_user_id=$1 AND verified_delivery_address IS NOT NULL FOR UPDATE")
        .bind(authority.end_user_id()).fetch_optional(&mut **tx).await?;
    let revision = requests::lock_state(tx, authority).await?;
    let now = context::now(tx).await?;
    let stored = requests::load(tx, context.environment, authority.end_user_id(), id)
        .await?
        .ok_or(AuthorityError::Forbidden)?;
    stored.binding.current(context, authority, revision, now)?;
    require(
        stored.state == "pending"
            && stored.binding.browser.as_ref() == browser
            && proof::matches(&stored.binding.digest()?, &stored.proof_hash, presented),
    )?;
    let key = crate::contact_primitives::comparison_key(&stored.binding.address)
        .map_err(|_| AuthorityError::Invalid)?;
    if !crate::contact_primitives::storage::available_to_owner(
        tx,
        context.environment,
        authority.end_user_id(),
        &key,
    )
    .await?
    {
        return Err(AuthorityError::Conflict.into());
    }
    let old:Option<(Uuid,String)>=sqlx::query_as("SELECT id,address FROM aegaeon.verified_contacts WHERE environment_id=$1 AND end_user_id=$2 AND contact_revision=$3 AND revoked_at IS NULL AND notification_eligible FOR UPDATE")
        .bind(context.environment).bind(authority.end_user_id()).bind(revision).fetch_optional(&mut **tx).await?;
    let result = Completion {
        contact_id: Uuid::new_v4(),
        revision: revision
            .checked_add(1)
            .filter(|v| *v < i64::MAX)
            .ok_or(AuthorityError::Exhausted)?,
    };
    sqlx::query("UPDATE aegaeon.verified_contacts SET revoked_at=$3 WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL")
        .bind(context.environment).bind(authority.end_user_id()).bind(now).execute(&mut **tx).await?;
    let inserted = sqlx::query("INSERT INTO aegaeon.verified_contacts(id,environment_id,end_user_id,contact_revision,address,proof_id,proof_purpose,verified_at,configuration_version_id,deployment_id,runtime_generation,local_credential_id,local_authority,identity_revision,recovery_eligible,notification_eligible) VALUES($1,$2,$3,$4,$5,$6,'contact_change',$7,$8,$9,$10,$11,$12,$13,true,true) ON CONFLICT (environment_id,comparison_key) WHERE revoked_at IS NULL DO NOTHING")
        .bind(result.contact_id).bind(context.environment).bind(authority.end_user_id()).bind(result.revision).bind(&stored.binding.address)
        .bind(id).bind(now).bind(context.configuration).bind(context.selection.deployment_id()).bind(context.selection.generation())
        .bind(authority.primary_factor_id()).bind(serde_json::to_value(authority)?).bind(authority.identity_revision()).execute(&mut **tx).await?;
    if inserted.rows_affected() == 0 {
        return Err(AuthorityError::Conflict.into());
    }
    sqlx::query("UPDATE aegaeon.verified_contact_states SET revision=$3 WHERE environment_id=$1 AND end_user_id=$2")
        .bind(context.environment).bind(authority.end_user_id()).bind(result.revision).execute(&mut **tx).await?;
    let changed=sqlx::query("UPDATE aegaeon.contact_verifications SET state='consumed',result_contact_id=$4,result_revision=$5,completed_at=$6 WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND state='pending'")
        .bind(context.environment).bind(authority.end_user_id()).bind(id).bind(result.contact_id).bind(result.revision).bind(now).execute(&mut **tx).await?;
    require(changed.rows_affected() == 1)?;
    outbox::supersede(tx, context.environment, PURPOSE, id, now).await?;
    requests::retire(tx, context.environment, authority.end_user_id(), now).await?;
    context
        .audit(
            tx,
            authority.end_user_id(),
            id,
            "verified_contact_changed",
            result.revision,
        )
        .await?;
    if let Some((target, address)) = old {
        messages::notice(tx, context, &stored.binding, target, &address, &result, now).await?;
    }
    messages::notice(
        tx,
        context,
        &stored.binding,
        result.contact_id,
        &stored.binding.address,
        &result,
        now,
    )
    .await?;
    require(context::now(tx).await? < stored.binding.expires_at)?;
    Ok(result)
}
