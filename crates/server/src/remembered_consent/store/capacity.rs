//! Live slots follow the same current factor/policy oracle as the listing.
use super::*;
use crate::local_credentials::LocalCredentialAuthority;
use aegaeon_pure::local_auth::policy::LocalAuthPolicy;
use sqlx::postgres::PgRow;
use std::collections::{HashMap, HashSet};

pub(super) struct Current {
    environment: Uuid,
    owner: Uuid,
    subject: Option<String>,
    policies: HashMap<Uuid, LocalAuthPolicy>,
}

impl Current {
    pub(super) async fn load(
        tx: &mut PgTransaction<'_>,
        authority: &Authority,
    ) -> sqlx::Result<Self> {
        crate::organizations::request_work::async_store::ensure_environment_if_scoped(
            authority.environment_id,
        )?;
        // Match the existing environment -> admission lock order and pin policy
        // activation through publication. No new per-row deletion is performed.
        let raw: serde_json::Value = sqlx::query_scalar(
            "SELECT cv.configuration_document FROM aegaeon.environments e
             JOIN aegaeon.configuration_versions cv ON cv.id=e.active_configuration_version_id AND cv.environment_id=e.id
             WHERE e.id=$1 AND e.status='ACTIVE' AND cv.status='ACTIVE' FOR SHARE OF e,cv")
            .bind(authority.environment_id).fetch_one(&mut **tx).await?;
        let document = crate::runtime_configuration::parse_configuration_document_v1(&raw)
            .map_err(|_| invalid())?;
        let subject = sqlx::query_scalar(
            "SELECT subject FROM aegaeon.end_users WHERE environment_id=$1 AND id=$2",
        )
        .bind(authority.environment_id)
        .bind(authority.end_user_id)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(Self {
            environment: authority.environment_id,
            owner: authority.end_user_id,
            subject,
            policies: HashMap::from([(
                authority.environment_id,
                document.policy.effective_local_auth_policy(),
            )]),
        })
    }

    fn local(&self, raw: Option<serde_json::Value>) -> Option<LocalCredentialAuthority> {
        let local: LocalCredentialAuthority = serde_json::from_value(raw?).ok()?;
        (local.environment_id() == self.environment
            && local.end_user_id() == self.owner
            && self.subject.as_deref() == Some(local.subject()))
        .then_some(local)
    }

    async fn resolve(
        &self,
        tx: &mut PgTransaction<'_>,
        candidates: &[(usize, LocalCredentialAuthority)],
    ) -> sqlx::Result<HashSet<usize>> {
        let Some(subject) = self.subject.as_deref() else {
            return Ok(HashSet::new());
        };
        Ok(
            LocalCredentialAuthority::current_inventory_rows_with_policy(
                tx,
                subject,
                Some(&self.policies),
                candidates,
            )
            .await?
            .into_iter()
            .collect(),
        )
    }

    pub(super) async fn row_live(
        &self,
        tx: &mut PgTransaction<'_>,
        row: &PgRow,
    ) -> sqlx::Result<bool> {
        let kind: String = row.try_get("origin_kind")?;
        let raw: Option<serde_json::Value> = row.try_get("local_authentication")?;
        match kind.as_str() {
            "upstream" => Ok(raw.is_none()),
            "local" => match self.local(raw) {
                Some(local) => Ok(self.resolve(tx, &[(0, local)]).await?.contains(&0)),
                None => Ok(false),
            },
            _ => Ok(false),
        }
    }

    pub(super) async fn local_count(
        &self,
        tx: &mut PgTransaction<'_>,
        authority: &Authority,
        remaining: i64,
    ) -> sqlx::Result<i64> {
        let mut count = 0;
        let mut after: Option<Uuid> = None;
        while count < remaining {
            let rows = sqlx::query(
                "SELECT id,local_authentication FROM aegaeon.remembered_consents
                WHERE environment_id=$1 AND end_user_id=$2 AND client_registration_id=$3
                  AND origin_kind='local' AND revoked_at IS NULL AND expires_at>clock_timestamp()
                  AND ($4::uuid IS NULL OR id>$4) ORDER BY id LIMIT 64",
            )
            .bind(self.environment)
            .bind(self.owner)
            .bind(authority.client_registration_id)
            .bind(after)
            .fetch_all(&mut **tx)
            .await?;
            if rows.is_empty() {
                break;
            }
            let exhausted = rows.len() < 64;
            let mut candidates = Vec::with_capacity(rows.len());
            for row in rows {
                after = Some(row.try_get("id")?);
                if let Some(local) = self.local(row.try_get("local_authentication")?) {
                    candidates.push((candidates.len(), local));
                }
            }
            count +=
                i64::try_from(self.resolve(tx, &candidates).await?.len()).map_err(|_| invalid())?;
            if exhausted {
                break;
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests;

pub(super) async fn prune_expired(tx: &mut PgTransaction<'_>, env: Uuid) -> sqlx::Result<()> {
    // An online approval can have a pending invitation issued just before
    // expiry. Preserve its revocation fact through the last possible deadline.
    sqlx::query(
        "DELETE FROM aegaeon.remembered_consents WHERE id IN (
            SELECT id FROM aegaeon.remembered_consents
            WHERE environment_id=$1 AND expires_at<=clock_timestamp()
              AND (grant_kind<>'organization_online'
                   OR expires_at<=clock_timestamp()-$2::bigint*interval '1 second')
            ORDER BY expires_at,id LIMIT 128 FOR UPDATE SKIP LOCKED)",
    )
    .bind(env)
    .bind(aegaeon_pure::organization_invitations::DEFAULT_INVITATION_SECONDS)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
