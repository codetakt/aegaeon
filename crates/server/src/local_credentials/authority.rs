//! Private provenance of a successful local password verification.
//!
//! Credential identity plus the owning identity revision names the verified
//! credential state. The existing database trigger advances that revision on
//! password insertion, replacement, revocation and deletion, as well as relevant
//! identity changes. A timestamp or the current presence of a password is not
//! interchangeable with this captured dependency.

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};
use std::collections::HashSet;
use uuid::Uuid;

const ACTIVE_CREDENTIALS: &str = "FROM aegaeon.end_user_password_credentials pc
    JOIN aegaeon.end_users u ON u.id=pc.end_user_id
    JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
    WHERE pc.status='ACTIVE' AND u.status='ACTIVE'";

#[derive(Eq, Hash, PartialEq)]
struct InventoryCredential {
    id: Uuid,
    user: Uuid,
    environment: Uuid,
    revision: i64,
    issuer_host: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCredentialAuthority {
    pub(super) version: u8,
    pub(super) issuer: String,
    pub(super) environment_id: Uuid,
    pub(super) end_user_id: Uuid,
    pub(super) subject: String,
    pub(super) credential_id: Uuid,
    pub(super) identity_revision: i64,
}

impl std::fmt::Debug for LocalCredentialAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCredentialAuthority")
            .finish_non_exhaustive()
    }
}

impl LocalCredentialAuthority {
    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }
    pub(crate) fn environment_id(&self) -> Uuid {
        self.environment_id
    }
    pub(crate) fn end_user_id(&self) -> Uuid {
        self.end_user_id
    }
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }
    pub(crate) fn credential_id(&self) -> Uuid {
        self.credential_id
    }
    pub(crate) fn identity_revision(&self) -> i64 {
        self.identity_revision
    }
    pub(crate) const fn achieved_profile(
        &self,
    ) -> aegaeon_pure::local_auth::policy::LocalAuthProfile {
        aegaeon_pure::local_auth::policy::LocalAuthProfile::PasswordOnly
    }
    pub(crate) fn dependency_present(payload: &str) -> Result<bool, serde_json::Error> {
        let value: serde_json::Value = serde_json::from_str(payload)?;
        Ok(value.get("local_authentication").is_some())
    }

    /// Presence is mandatory, including an explicit null for nonlocal authority.
    /// Historical absence cannot establish that a credential was not involved.
    pub(crate) fn deserialize_dependency<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Option::<Self>::deserialize(deserializer)
    }

    pub(crate) fn matches_subject(&self, subject: &str) -> bool {
        self.version == 1
            && self.subject == subject
            && !self.subject.is_empty()
            && self.subject.len() <= 2048
            && !self.subject.chars().any(char::is_control)
            && !self.issuer.is_empty()
            && self.issuer.len() <= 2048
            && super::identity::issuer_host_from_url(&self.issuer).is_some()
            && [self.environment_id, self.end_user_id, self.credential_id]
                .iter()
                .all(|id| !id.is_nil())
            && (1..i64::MAX).contains(&self.identity_revision)
    }

    /// A publication caller holds the returned row locks in its own transaction.
    /// Read-only admission is an observation, not a promise to recall later work.
    pub(crate) async fn current_on(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        if !self.matches_subject(subject) {
            return Ok(false);
        }
        crate::organizations::request_work::async_store::ensure_environment_if_scoped(
            self.environment_id,
        )?;
        let Some(host) = super::identity::issuer_host_from_url(&self.issuer) else {
            return Ok(false);
        };
        let locking = if lock { " FOR SHARE OF u,pc" } else { "" };
        let query = format!(
            "SELECT pc.id {ACTIVE_CREDENTIALS}
            AND pc.id=$1 AND u.id=$2 AND u.environment_id=$3 AND u.subject=$4 COLLATE \"C\"
            AND u.organization_identity_revision=$5 AND e.issuer_host=$6{locking}"
        );
        Ok(sqlx::query_scalar::<_, Uuid>(&query)
            .bind(self.credential_id)
            .bind(self.end_user_id)
            .bind(self.environment_id)
            .bind(subject)
            .bind(self.identity_revision)
            .bind(host)
            .fetch_optional(connection)
            .await?
            .is_some())
    }

    /// Resolve all local credential dependencies of one inventory page in a single observation.
    pub(crate) async fn current_inventory_rows(
        connection: &mut PgConnection,
        subject: &str,
        dependencies: &[(usize, Self)],
    ) -> Result<Vec<usize>, sqlx::Error> {
        let mut expected = Vec::new();
        let mut ids = Vec::new();
        for (index, authority) in dependencies {
            if !authority.matches_subject(subject) {
                continue;
            }
            crate::organizations::request_work::async_store::ensure_environment_if_scoped(
                authority.environment_id,
            )?;
            if let Some(issuer_host) = super::identity::issuer_host_from_url(&authority.issuer) {
                ids.push(authority.credential_id);
                expected.push((
                    *index,
                    InventoryCredential {
                        id: authority.credential_id,
                        user: authority.end_user_id,
                        environment: authority.environment_id,
                        revision: authority.identity_revision,
                        issuer_host,
                    },
                ));
            }
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let query = format!(
            "SELECT pc.id, u.id AS user_id, u.environment_id,
            u.organization_identity_revision, e.issuer_host {ACTIVE_CREDENTIALS}
            AND pc.id=ANY($1) AND u.subject=$2 COLLATE \"C\""
        );
        let rows = sqlx::query(&query)
            .bind(&ids)
            .bind(subject)
            .fetch_all(connection)
            .await?;
        let mut active = HashSet::with_capacity(rows.len());
        for row in rows {
            active.insert(InventoryCredential {
                id: row.try_get("id")?,
                user: row.try_get("user_id")?,
                environment: row.try_get("environment_id")?,
                revision: row.try_get("organization_identity_revision")?,
                issuer_host: row.try_get("issuer_host")?,
            });
        }
        Ok(expected
            .into_iter()
            .filter_map(|(index, credential)| active.contains(&credential).then_some(index))
            .collect())
    }
}
