use super::*;
use crate::authcode::types::{AccessToken, BearerTokenMeta};
use crate::local_credentials::LocalCredentialAuthority;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalAuthentication {
    pub version: u8,
    #[serde(deserialize_with = "LocalCredentialAuthority::deserialize_dependency")]
    pub local_authentication: Option<LocalCredentialAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time_epoch_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
}
#[derive(Clone)]
pub(super) struct Record {
    pub device_digest: Vec<u8>,
    pub client_id: String,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub environment_id: Option<String>,
    pub status: i16,
    pub subject: Option<String>,
    pub approval_authentication: Option<String>,
    pub expires_us: i64,
    pub last_poll_us: Option<i64>,
    pub interval_secs: i64,
}
impl sqlx::FromRow<'_, sqlx::postgres::PgRow> for Record {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            device_digest: row.try_get("device_digest")?,
            client_id: row.try_get("client_id")?,
            scope: row.try_get("scope")?,
            resource: row.try_get("resource")?,
            environment_id: row.try_get("environment_id")?,
            status: row.try_get("status")?,
            subject: row.try_get("subject")?,
            approval_authentication: row.try_get("approval_authentication")?,
            expires_us: row.try_get("expires_us")?,
            last_poll_us: row.try_get("last_poll_us")?,
            interval_secs: row.try_get("interval_secs")?,
        })
    }
}
impl Record {
    /// SQL NULL denotes historical approval without trustworthy provenance.
    pub(super) fn approval(&self) -> Result<Option<ApprovalAuthentication>, String> {
        self.approval_authentication
            .as_deref()
            .map(|payload| {
                let approval: ApprovalAuthentication =
                    serde_json::from_str(payload).map_err(|_| unavailable())?;
                if approval.version != 1
                    || approval.local_authentication.as_ref().is_some_and(|local| {
                        !self
                            .subject
                            .as_deref()
                            .is_some_and(|subject| local.matches_subject(subject))
                            || approval
                                .amr
                                .as_ref()
                                .is_some_and(|amr| *amr != local.amr_strings())
                    })
                {
                    return Err(unavailable());
                }
                Ok(approval)
            })
            .transpose()
    }
    pub(super) async fn current_approval_on(
        &self,
        conn: &mut PgConnection,
    ) -> Result<bool, String> {
        let Some(approval) = self.approval()? else {
            return Ok(false);
        };
        match approval.local_authentication {
            Some(_) if approval.auth_time_epoch_secs.is_none() => Ok(false),
            Some(local) => local
                .current_under_policy_on(
                    conn,
                    self.subject.as_deref().ok_or_else(unavailable)?,
                    None,
                    approval.auth_time_epoch_secs,
                    true,
                )
                .await
                .map_err(|_| unavailable()),
            None => Ok(true),
        }
    }
}
/// An approved current-row observation, usable only by the matching SQL grant store.
/// Polling does not consume this approval. Only a confirmed token transaction does.
#[derive(Clone)]
pub(crate) struct PostgresDeviceGrantCommit {
    pub(crate) database: PostgresGrantDatabase,
    pub(super) expected: Record,
    pub(super) audience: String,
}
pub(crate) type DeviceApprovalContext = (
    Option<LocalCredentialAuthority>,
    Option<i64>,
    Option<String>,
    Option<Vec<String>>,
);

impl PostgresDeviceGrantCommit {
    pub(crate) fn approval_context(&self) -> Result<DeviceApprovalContext, String> {
        let approval = self.expected.approval()?.ok_or_else(unavailable)?;
        let amr = approval.amr.or_else(|| {
            approval
                .local_authentication
                .as_ref()
                .map(LocalCredentialAuthority::amr_strings)
        });
        Ok((
            approval.local_authentication,
            approval.auth_time_epoch_secs,
            approval.acr,
            amr,
        ))
    }
    pub(crate) fn local_authentication(&self) -> Result<Option<LocalCredentialAuthority>, String> {
        Ok(self
            .expected
            .approval()?
            .ok_or_else(unavailable)?
            .local_authentication)
    }
    pub(crate) fn matches(&self, access: &AccessToken, meta: &BearerTokenMeta) -> bool {
        access.client_id == self.expected.client_id
            && Some(&access.user_id) == self.expected.subject.as_ref()
            && access.scope == self.expected.scope
            && meta.audience == self.audience
            && access.refresh_grant.is_none()
            && meta.refresh_parent.is_none()
            && self
                .local_authentication()
                .is_ok_and(|local| local == meta.local_authentication)
    }
    pub(crate) async fn lock_on(&self, conn: &mut PgConnection) -> Result<(), String> {
        let observed=sqlx::query_as::<_,Record>("SELECT * FROM aegaeon.runtime_device_codes WHERE namespace=$1 AND device_digest=$2 FOR UPDATE")
            .bind(self.database.namespace.as_ref()).bind(&self.expected.device_digest).fetch_optional(&mut *conn).await.map_err(|_|unavailable())?.ok_or_else(unavailable)?;
        let expected = &self.expected;
        if observed.status != 1
            || observed.client_id != expected.client_id
            || observed.subject != expected.subject
            || observed.scope != expected.scope
            || observed.resource != expected.resource
            || observed.environment_id != expected.environment_id
            || observed.expires_us != expected.expires_us
            || observed.approval_authentication != expected.approval_authentication
            || clock(conn).await? >= observed.expires_us
        {
            return Err(unavailable());
        }
        if !observed.current_approval_on(conn).await? {
            return Err(unavailable());
        }
        Ok(())
    }
    pub(crate) async fn consume_on(&self, conn: &mut PgConnection) -> Result<(), String> {
        if clock(conn).await? >= self.expected.expires_us {
            return Err(unavailable());
        }
        let deleted=sqlx::query("DELETE FROM aegaeon.runtime_device_codes WHERE namespace=$1 AND device_digest=$2 AND status=1")
            .bind(self.database.namespace.as_ref()).bind(&self.expected.device_digest).execute(conn).await.map_err(|_|unavailable())?.rows_affected();
        if deleted != 1 {
            return Err(unavailable());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ApprovalAuthentication;

    #[test]
    fn device_approval_requires_explicit_credential_dependency() {
        for invalid in [
            r#"{"version":1}"#,
            r#"{"version":1,"local_authentication":{},"other":null}"#,
        ] {
            assert!(serde_json::from_str::<ApprovalAuthentication>(invalid).is_err());
        }
        let explicit = serde_json::from_str::<ApprovalAuthentication>(
            r#"{"version":1,"local_authentication":null}"#,
        )
        .unwrap();
        assert!(explicit.local_authentication.is_none());
    }
}
