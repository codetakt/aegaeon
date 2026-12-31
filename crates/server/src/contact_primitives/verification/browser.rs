//! A browser proof remains bound to the exact PostgreSQL session that requested it.
use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserBinding {
    namespace: String,
    token_digest: [u8; 32],
    payload_digest: [u8; 32],
}

impl BrowserBinding {
    pub(crate) fn new(namespace: String, sid: &str, payload: &str) -> Self {
        Self {
            namespace,
            token_digest: sha256_digest(sid.as_bytes()),
            payload_digest: sha256_digest(payload.as_bytes()),
        }
    }

    pub(crate) fn form_namespace(&self, prefix: &str, action: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let digest = sha256_digest(
            format!(
                "{}:{action}:{}",
                self.namespace,
                URL_SAFE_NO_PAD.encode(self.token_digest)
            )
            .as_bytes(),
        );
        format!("{prefix}:{}", URL_SAFE_NO_PAD.encode(digest))
    }

    pub(super) async fn current_on(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &Context,
        local: &LocalCredentialAuthority,
    ) -> Result<(), RepositoryError> {
        let namespace = crate::config::RuntimeStateNamespace::from_generation(
            context.environment,
            context.selection.generation(),
        )
        .flow_namespace("browser", "session");
        require(self.namespace == namespace)?;
        // SHARE blocks logout, eviction and cleanup through the caller's commit.
        // Repeating this at the end also checks expiry after other lock waits.
        let payload: Option<String> = sqlx::query_scalar(
            "SELECT payload FROM aegaeon.runtime_browser_sessions WHERE namespace=$1 AND token_digest=$2 AND expires_at>clock_timestamp() FOR SHARE",
        ).bind(&self.namespace).bind(self.token_digest.as_slice()).fetch_optional(&mut **tx).await?;
        let payload = payload.ok_or(AuthorityError::Forbidden)?;
        require(sha256_digest(payload.as_bytes()) == self.payload_digest)?;
        let saved: serde_json::Value = serde_json::from_str(&payload)?;
        let authenticated_at = saved["auth_time_epoch_secs"]
            .as_i64()
            .ok_or(AuthorityError::Forbidden)?;
        require(
            local
                .current_under_policy_on(
                    tx,
                    local.subject(),
                    Some(&context.local_auth_policy),
                    Some(authenticated_at),
                    true,
                )
                .await?,
        )?;
        require(
            saved["local_authentication"] == serde_json::to_value(local)?
                && saved["user_id"].as_str() == Some(local.subject())
                && saved["original_authentication"].is_null()
                && saved["upstream_logout"].is_null()
                && context.session_acr_matches(local, saved["acr"].as_str()),
        )
    }
}

pub(super) async fn check(
    binding: Option<&BrowserBinding>,
    tx: &mut Transaction<'_, Postgres>,
    context: &Context,
    local: &LocalCredentialAuthority,
) -> Result<(), RepositoryError> {
    if let Some(binding) = binding {
        binding.current_on(tx, context, local).await?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) async fn policy(
    pool: &PgPool,
    environment: Uuid,
    issuer: &str,
) -> Result<(Selection, Option<String>), RepositoryError> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let mut tx = connection.begin().await?;
        let context = Context::environment(&mut tx, environment).await?;
        require(context.issuer == issuer)?;
        tx.rollback().await?;
        Ok((context.selection, context.local_acr))
    }
    .await;
    connection.release().await;
    result
}

pub(crate) async fn session_policy(
    pool: &PgPool,
    environment: Uuid,
    issuer: &str,
    local: &LocalCredentialAuthority,
    session_acr: Option<&str>,
    authenticated_at: i64,
) -> Result<(Selection, bool), RepositoryError> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let mut tx = connection.begin().await?;
        let context = Context::environment(&mut tx, environment).await?;
        require(context.issuer == issuer)?;
        let ok = !local.is_legacy_v1()
            && local.environment_id() == environment
            && local.issuer() == issuer
            && context.session_acr_matches(local, session_acr)
            && Box::pin(local.current_under_policy_on(
                &mut tx,
                local.subject(),
                Some(&context.local_auth_policy),
                Some(authenticated_at),
                true,
            ))
            .await?;
        tx.rollback().await?;
        Ok((context.selection, ok))
    }
    .await;
    connection.release().await;
    result
}
