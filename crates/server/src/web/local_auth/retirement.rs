//! Check the database projection while the factor writer holds the account lock.
use crate::local_credentials::factors::FactorError;
use crate::policy::local_authentication::LocalAuthenticationPolicy;
use aegaeon_pure::local_auth::policy::LocalAuthPolicy;
use sqlx::Row;

pub(in crate::web) struct ActivePolicy {
    pub version: uuid::Uuid,
    pub policy: LocalAuthPolicy,
    pub document: Option<LocalAuthenticationPolicy>,
}

pub(in crate::web) async fn lock(
    db: &mut sqlx::PgConnection,
    environment: uuid::Uuid,
    runtime: &LocalAuthPolicy,
) -> Result<ActivePolicy, FactorError> {
    // Use the activation lock order. A missing or stale projection is a
    // storage failure, distinct from an explicitly unconfigured local policy.
    let version: uuid::Uuid = sqlx::query_scalar(
        "SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=$1 FOR SHARE",
    )
    .bind(environment)
    .fetch_one(&mut *db)
    .await?;
    let row = sqlx::query(
        "SELECT local_authentication, acr_values_supported, local_password_acr
           FROM aegaeon.environment_policies
          WHERE environment_id=$1 AND configuration_version_id=$2 FOR SHARE",
    )
    .bind(environment)
    .bind(version)
    .fetch_one(db)
    .await?;
    let document = row
        .try_get::<Option<sqlx::types::Json<LocalAuthenticationPolicy>>, _>("local_authentication")?
        .map(|json| json.0);
    let policy = if let Some(policy) = &document {
        let supported: Vec<String> = row.try_get("acr_values_supported")?;
        let password_acr: Option<String> = row.try_get("local_password_acr")?;
        policy
            .validate(&supported, password_acr.as_deref())
            .map_err(|_| FactorError::Unavailable)?
    } else {
        runtime.clone()
    };
    Ok(ActivePolicy {
        version,
        policy,
        document,
    })
}
