//! Private provenance of a successful local password verification.
//!
//! Credential identity plus the owning identity revision names the verified
//! credential state. The existing database trigger advances that revision on
//! password insertion, replacement, revocation and deletion, as well as relevant
//! identity changes. A timestamp or the current presence of a password is not
//! interchangeable with this captured dependency.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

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
        let query = "SELECT pc.id FROM aegaeon.end_user_password_credentials pc
            JOIN aegaeon.end_users u ON u.id=pc.end_user_id
            JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
            WHERE pc.id=$1 AND pc.status='ACTIVE' AND u.id=$2
              AND u.environment_id=$3 AND u.subject=$4 COLLATE \"C\"
              AND u.organization_identity_revision=$5 AND u.status='ACTIVE'
              AND e.issuer_host=$6";
        let query = if lock {
            format!("{query} FOR SHARE OF u,pc")
        } else {
            query.to_owned()
        };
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
}
