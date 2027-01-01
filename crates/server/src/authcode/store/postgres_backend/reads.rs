use super::records::Capability;
use super::*;
use crate::local_credentials::LocalCredentialAuthority;

enum CredentialDependency {
    Missing,
    Nonlocal,
    Local(LocalCredentialAuthority, String, Option<i64>),
}

pub(super) struct Observed {
    pub row: Capability,
    pub(super) credential_active: bool,
    pub now_us: i64,
    pub family_active: bool,
    pub subject_active: bool,
    pub family_expires: Option<i64>,
    pub root_active: bool,
    pub root_expires: Option<i64>,
}

pub(super) fn observation_query(relation: &str) -> String {
    format!("SELECT c.*,floor(extract(epoch from clock_timestamp())*1000000)::bigint AS now_us, coalesce(s.generation=c.subject_generation,false) AS subject_active,
    CASE WHEN c.family_id IS NULL THEN true ELSE coalesce(NOT f.revoked AND f.version=1 AND f.client_digest=c.client_digest AND f.subject_digest=c.subject_digest AND f.subject_generation=c.subject_generation,false) END AS family_active,f.expires_us AS family_expires,
    CASE WHEN c.root_id IS NULL THEN true ELSE coalesce(NOT r.revoked AND r.client_digest=c.client_digest AND r.subject_digest=c.subject_digest AND r.subject_generation=c.subject_generation AND r.family_id IS NOT DISTINCT FROM c.family_id,false) END AS root_active,r.expires_us AS root_expires
 FROM {relation} c
    LEFT JOIN aegaeon.runtime_token_subjects s ON (s.namespace,s.subject_digest)=(c.namespace,c.subject_digest)
    LEFT JOIN aegaeon.runtime_refresh_families f ON (f.namespace,f.id)=(c.namespace,c.family_id)
    LEFT JOIN aegaeon.runtime_exchange_roots r ON (r.namespace,r.id)=(c.namespace,c.root_id)
")
}

fn read_query() -> String {
    format!(
        "{} WHERE c.namespace=$1 AND c.token_digest=$2",
        observation_query("aegaeon.runtime_token_capabilities")
    )
}

impl Observed {
    fn credential_dependency(
        &self,
        requested: Option<&str>,
    ) -> Result<CredentialDependency, String> {
        let payload = match self.row.kind {
            1 => self.row.metadata.as_deref().ok_or_else(unavailable)?,
            2 => &self.row.payload,
            _ => return Err(unavailable()),
        };
        if !LocalCredentialAuthority::dependency_present(payload).map_err(|_| unavailable())? {
            return Ok(CredentialDependency::Missing);
        }
        let (authority, subject, authenticated_at) = match self.row.kind {
            1 => {
                let raw: AccessToken =
                    serde_json::from_str(&self.row.payload).map_err(|_| unavailable())?;
                let (_, meta) = self.row.access(requested.unwrap_or(&raw.token))?;
                (
                    meta.local_authentication,
                    meta.user_id,
                    meta.auth_time_epoch_secs,
                )
            }
            2 => {
                let raw: RefreshToken =
                    serde_json::from_str(&self.row.payload).map_err(|_| unavailable())?;
                let token = self.row.refresh(requested.unwrap_or(&raw.token))?;
                (
                    token.local_authentication,
                    token.user_id,
                    Some(token.auth_time_epoch_secs),
                )
            }
            _ => return Err(unavailable()),
        };
        Ok(match authority {
            Some(authority) => CredentialDependency::Local(authority, subject, authenticated_at),
            None => CredentialDependency::Nonlocal,
        })
    }

    // Raw SQL observation alone never establishes current credential authority.
    pub(super) async fn check_credential_on(
        &mut self,
        connection: &mut PgConnection,
        requested: Option<&str>,
    ) -> Result<bool, String> {
        self.credential_active = match self.credential_dependency(requested)? {
            CredentialDependency::Missing => return Ok(false),
            CredentialDependency::Nonlocal => true,
            CredentialDependency::Local(_, _, None) => false,
            CredentialDependency::Local(authority, subject, authenticated_at) => authority
                .current_under_policy_on(connection, &subject, None, authenticated_at, false)
                .await
                .map_err(|_| unavailable())?,
        };
        Ok(true)
    }

    pub(super) async fn check_inventory_page(
        rows: &mut [Self],
        connection: &mut PgConnection,
        subject: &str,
    ) -> Result<(), String> {
        let mut local = Vec::new();
        let mut cutoffs = std::collections::HashMap::new();
        for (index, row) in rows.iter_mut().enumerate() {
            match row.credential_dependency(None)? {
                CredentialDependency::Missing => {}
                CredentialDependency::Nonlocal => row.credential_active = true,
                CredentialDependency::Local(_, _, None) => {}
                CredentialDependency::Local(authority, token_subject, Some(authenticated_at)) => {
                    if token_subject != subject {
                        return Err(unavailable());
                    }
                    let key = (authority.end_user_id(), authority.environment_id());
                    let cutoff = if let Some(cutoff) = cutoffs.get(&key) {
                        *cutoff
                    } else {
                        let cutoff: Option<i64> = sqlx::query_scalar(
                        "SELECT organization_reauthentication_after FROM aegaeon.end_users WHERE id=$1 AND environment_id=$2",
                    ).bind(authority.end_user_id()).bind(authority.environment_id())
                        .fetch_optional(&mut *connection).await.map_err(|_| unavailable())?;
                        cutoffs.insert(key, cutoff);
                        cutoff
                    };
                    if cutoff.is_some_and(|cutoff| authenticated_at > cutoff) {
                        local.push((index, authority));
                    }
                }
            }
        }
        let current = LocalCredentialAuthority::current_inventory_rows(connection, subject, &local)
            .await
            .map_err(|_| unavailable())?;
        for index in current {
            rows[index].credential_active = true;
        }
        Ok(())
    }

    fn authority(
        &self,
        deadline: SystemTime,
        root: Option<&crate::policy::token_exchange::ExchangeRoot>,
    ) -> Result<bool, String> {
        let family = self.row.family_id.is_none()
            || self.family_expires.is_some_and(|expires| {
                expires > self.now_us && micros(deadline).is_ok_and(|end| expires >= end)
            });
        let root = match root {
            None => self.row.root_id.is_none(),
            Some(root) => {
                self.root_expires == Some(micros(root.expires_at)?)
                    && self
                        .root_expires
                        .is_some_and(|expires| expires > self.now_us)
            }
        };
        Ok(self.credential_active
            && !self.row.revoked
            && self.subject_active
            && self.family_active
            && family
            && self.root_active
            && root)
    }

    pub(super) fn active_access(
        &self,
        requested: &str,
    ) -> Result<Option<(AccessToken, BearerTokenMeta)>, String> {
        if self.row.kind != 1 {
            return Ok(None);
        }
        let (access, meta) = self.row.access(requested)?;
        let deadline = super::super::refresh_grants::descendant_deadline(&access, &meta, None)
            .map_err(str::to_string)?;
        if self.row.expires_us <= self.now_us
            || !self.authority(deadline, access.exchange_root.as_ref())?
        {
            return Ok(None);
        }
        Ok(Some((access, meta)))
    }

    pub(super) fn current_refresh(&self, requested: &str) -> Result<Option<RefreshToken>, String> {
        if self.row.kind != 2 {
            return Ok(None);
        }
        let token = self.row.refresh(requested)?;
        if !self.authority(
            token.expires_at,
            token.exchange_grant.as_ref().and_then(|g| g.root()),
        )? {
            return Ok(None);
        }
        Ok(Some(token))
    }
}

impl PostgresTokenStoreBackend {
    pub(super) async fn load_on(
        &self,
        connection: &mut PgConnection,
        requested: &str,
        lock: bool,
    ) -> Result<Option<Observed>, String> {
        let query = if lock {
            format!("{} FOR UPDATE OF c", read_query())
        } else {
            read_query()
        };
        let mut row = sqlx::query_as::<_, Observed>(&query)
            .bind(self.database.namespace.as_ref())
            .bind(sha256_digest(requested.as_bytes()).as_slice())
            .fetch_optional(&mut *connection)
            .await
            .map_err(|_| unavailable())?;
        if let Some(row) = &mut row {
            if !row.check_credential_on(connection, Some(requested)).await? {
                return Ok(None);
            }
        }
        if lock {
            if let Some(row) = &mut row {
                row.now_us = clock(connection).await?.0;
            }
        }
        Ok(row)
    }

    pub(super) async fn load(&self, requested: &str) -> Result<Option<Observed>, String> {
        let mut connection = AdmittedConnection::acquire(&self.database.pool)
            .await
            .map_err(|_| unavailable())?;
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            self.load_on(
                connection.as_mut().map_err(|_| unavailable())?,
                requested,
                false,
            ),
        )
        .await
        .map_err(|_| unavailable())
        .and_then(|r| r.map_err(|_| unavailable()));
        connection.release().await;
        result
    }

    pub(in crate::authcode::store) async fn access(
        &self,
        requested: &str,
    ) -> Result<Option<(AccessToken, BearerTokenMeta)>, String> {
        self.load(requested)
            .await?
            .map(|row| row.active_access(requested))
            .transpose()
            .map(Option::flatten)
    }

    pub(in crate::authcode::store) async fn refresh(
        &self,
        requested: &str,
    ) -> Result<Option<RefreshToken>, String> {
        self.load(requested)
            .await?
            .map(|row| row.current_refresh(requested))
            .transpose()
            .map(Option::flatten)
    }

    pub(in crate::authcode::store) async fn observe_access(
        &self,
        requested: &str,
    ) -> Result<Option<AccessToken>, String> {
        self.load(requested)
            .await?
            .filter(|row| row.row.kind == 1)
            .map(|row| row.row.access(requested).map(|(access, _)| access))
            .transpose()
    }
}

impl sqlx::FromRow<'_, sqlx::postgres::PgRow> for Observed {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            row: Capability::from_row(row)?,
            credential_active: false,
            now_us: row.try_get("now_us")?,
            family_active: row.try_get("family_active")?,
            subject_active: row.try_get("subject_active")?,
            family_expires: row.try_get("family_expires")?,
            root_active: row.try_get("root_active")?,
            root_expires: row.try_get("root_expires")?,
        })
    }
}
