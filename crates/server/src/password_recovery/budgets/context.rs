use super::{require, Attempt, BudgetKey};
use crate::organizations::{repository::RepositoryError, AuthorityError};
use sqlx::{Postgres, Row, Transaction};

pub(super) async fn validate(
    tx: &mut Transaction<'_, Postgres>,
    key: &BudgetKey,
    attempt: &Attempt<'_>,
) -> Result<(), RepositoryError> {
    let owner =
        crate::organizations::request_work::async_store::current_epoch_owner(attempt.environment)?;
    let selection = owner
        .epoch_binding()?
        .runtime_selection()
        .map_err(|_| AuthorityError::Forbidden)?;
    let row = sqlx::query("SELECT e.issuer_url,cv.configuration_document FROM aegaeon.environments e JOIN aegaeon.tenants t ON t.id=e.tenant_id JOIN aegaeon.teams team ON team.id=t.team_id JOIN aegaeon.configuration_versions cv ON cv.id=e.active_configuration_version_id AND cv.environment_id=e.id WHERE e.id=$1 AND e.status='ACTIVE' AND t.status='ACTIVE' AND team.status='ACTIVE' AND cv.status='ACTIVE' FOR SHARE OF e,t,team,cv")
        .bind(attempt.environment).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
    let raw = row.try_get("configuration_document")?;
    let document = crate::runtime_configuration::parse_configuration_document_v1(&raw)?;
    let issuer: String = row.try_get("issuer_url")?;
    require(document.issuer_url == issuer)?;
    let policy = document
        .password_recovery
        .ok_or(AuthorityError::Forbidden)?;
    policy.validate(&document.policy)?;
    require(policy.environment_id == attempt.environment && policy.budget_key_sha256 == key.pin())?;
    document
        .environment_notification_delivery
        .ok_or(AuthorityError::Forbidden)?
        .channel_for(attempt.environment, selection.deployment_id())?;
    if let Some(account) = attempt.account {
        require(account.environment_id() == attempt.environment && account.issuer() == issuer)?;
        require(account.current_on(tx, account.subject(), true).await?)?;
        // #581 F-6: a reset email is only delivered or verified for an account
        // that already holds a password row; passkey-only accounts are refused.
        require(
            crate::local_credentials::password_reset_permitted(tx, account.end_user_id()).await?,
        )?;
    }
    let digest = key.digest();
    sqlx::query("INSERT INTO aegaeon.password_recovery_budget_keys(environment_id,key_digest) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(attempt.environment).bind(digest.as_slice()).execute(&mut **tx).await?;
    let registered: Vec<u8> = sqlx::query_scalar(
        "SELECT key_digest FROM aegaeon.password_recovery_budget_keys WHERE environment_id=$1",
    )
    .bind(attempt.environment)
    .fetch_one(&mut **tx)
    .await?;
    require(registered.as_slice() == digest)
}
