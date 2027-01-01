use super::{policy, registration, Binding, GrantKind, Request};
use crate::authcode::types::DpopKeyThumbprint;
use crate::remembered_consent::{self, Authority, Ceiling, Grant, OrganizationAuthority};
use aegaeon_pure::local_auth::policy::LocalAuthPolicy;
use serde::{Deserialize, Serialize};
use sqlx::{PgTransaction, Row};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Origin {
    Local(Box<crate::local_credentials::LocalCredentialAuthority>),
    Upstream(Box<crate::organizations::authentication::UpstreamOwner>),
    /// Pre-#580 persisted `"origin": "local"` representation without embedded
    /// factor provenance: decodes without `503` storage/codec failures and
    /// deterministically evaluates as inactive (`Ok(false)` / `invalid_grant`).
    LegacyUnboundLocal,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum TaggedOrigin {
    Local(Box<crate::local_credentials::LocalCredentialAuthority>),
    Upstream(Box<crate::organizations::authentication::UpstreamOwner>),
}

impl Serialize for Origin {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Local(local) => TaggedOrigin::Local(local.clone()).serialize(serializer),
            Self::Upstream(upstream) => {
                TaggedOrigin::Upstream(upstream.clone()).serialize(serializer)
            }
            Self::LegacyUnboundLocal => serializer.serialize_str("local"),
        }
    }
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.as_str() == Some("local") {
            return Ok(Self::LegacyUnboundLocal);
        }
        match serde_json::from_value::<TaggedOrigin>(value).map_err(serde::de::Error::custom)? {
            TaggedOrigin::Local(local) => Ok(Self::Local(local)),
            TaggedOrigin::Upstream(upstream) => Ok(Self::Upstream(upstream)),
        }
    }
}

/// Private issuer metadata carried from code publication through each descendant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub(crate) binding: Binding,
    pub(crate) origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) local_acr: Option<String>,
    pub(crate) authority: Authority,
    pub(crate) ceiling: Ceiling,
    pub(crate) client_id: String,
    pub(crate) subject: String,
    pub(crate) sender: DpopKeyThumbprint,
    pub(crate) approval_id: Option<Uuid>,
    pub(crate) auth_time: i64,
    pub(crate) expires_at: i64,
}

// Native writers must use the policy read under the registration locks,
// never an absent policy or a snapshot taken before the transaction.
enum Publication<'a> {
    Runtime(&'a LocalAuthPolicy),
    Native(Option<&'a crate::application_authorization::grant::Grant>),
}

impl Dependency {
    pub(crate) fn deadline(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(self.expires_at).ok()?))
    }

    pub(crate) fn remaining_seconds(&self, now: SystemTime) -> Option<u64> {
        self.deadline()?
            .duration_since(now)
            .ok()
            .map(|d| d.as_secs())
            .filter(|s| *s > 0)
    }

    pub(crate) fn permits_exchange(
        &self,
        audience: &str,
        scope: Option<&str>,
        organization_selection: bool,
    ) -> bool {
        match &self.authority.grant {
            Grant::OidcOffline => {
                !organization_selection
                    && audience == self.authority.token_resource
                    && scope.is_none_or(|v| v.split(' ').all(|s| self.ceiling.scopes.contains(s)))
            }
            Grant::OrganizationOffline { organization } => {
                organization_selection && audience == organization.rar_audience
            }
            Grant::OrganizationOnline { .. } => false,
        }
    }

    fn matches_authority(&self) -> bool {
        let a = &self.authority;
        let b = &self.binding;
        let r = &b.registration;
        (
            a.environment_id,
            a.client_registration_id,
            a.client_revision,
            a.profile_revision,
            a.policy_id,
            a.policy_revision,
        ) == (
            r.environment_id,
            r.registration_id,
            r.client_revision,
            r.profile_revision,
            b.policy_id,
            b.policy_revision,
        ) && a.token_resource == b.target.resource
            && match (&a.grant, b.target.kind) {
                (Grant::OidcOffline, GrantKind::OidcOffline) => b.target.audience.is_none(),
                (Grant::OrganizationOffline { organization }, GrantKind::OrganizationOffline) => {
                    b.target.audience.as_ref() == Some(&organization.rar_audience)
                }
                _ => false,
            }
    }

    async fn subject_current(
        &self,
        tx: &mut PgTransaction<'_>,
        issuer: &str,
        local_policy: &LocalAuthPolicy,
    ) -> sqlx::Result<bool> {
        let authority = &self.authority;
        let environment = authority.environment_id;
        let subject = self.subject.as_str();
        let owner: Option<Uuid> = sqlx::query_scalar(
            r#"SELECT id FROM aegaeon.end_users
            WHERE environment_id=$1 AND id=$2 AND subject=$3 COLLATE "C" AND status='ACTIVE'
              AND organization_identity_revision=$4 AND organization_reauthentication_after<$5
              AND $6 > floor(extract(epoch FROM clock_timestamp()))::bigint FOR SHARE"#,
        )
        .bind(environment)
        .bind(authority.end_user_id)
        .bind(subject)
        .bind(authority.identity_revision)
        .bind(self.auth_time)
        .bind(self.expires_at)
        .fetch_optional(&mut **tx)
        .await?;
        if owner.is_none() {
            return Ok(false);
        }
        match &self.origin {
            Origin::LegacyUnboundLocal => return Ok(false),
            Origin::Local(local) => {
                if local.environment_id() != environment
                    || local.end_user_id() != authority.end_user_id
                    || local.identity_revision() != authority.identity_revision
                    || local.issuer() != issuer
                    || !local.session_satisfies_policy(
                        local_policy,
                        self.local_acr.as_deref(),
                        None,
                    )
                    || !local
                        .current_under_policy_on(
                            tx,
                            subject,
                            Some(local_policy),
                            Some(self.auth_time),
                            true,
                        )
                        .await?
                {
                    return Ok(false);
                }
            }
            Origin::Upstream(facts) => {
                if self.local_acr.is_some()
                    || facts.context.environment_id != environment
                    || facts.subject != subject
                    || facts.identity_revision != authority.identity_revision
                    || facts.current_owner(tx, issuer, self.auth_time).await?
                        != Some(authority.end_user_id)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(crate) async fn live_with_policy(
        &self,
        tx: &mut PgTransaction<'_>,
        environment: Uuid,
        client_id: &str,
        subject: &str,
        local_policy: &LocalAuthPolicy,
    ) -> sqlx::Result<bool> {
        Box::pin(self.live(
            tx,
            environment,
            client_id,
            subject,
            Publication::Runtime(local_policy),
        ))
        .await
    }

    pub(crate) async fn live_for_native_publication(
        &self,
        tx: &mut PgTransaction<'_>,
        environment: Uuid,
        client_id: &str,
        subject: &str,
        projection: Option<&crate::application_authorization::grant::Grant>,
    ) -> sqlx::Result<bool> {
        Box::pin(self.live(
            tx,
            environment,
            client_id,
            subject,
            Publication::Native(projection),
        ))
        .await
    }

    async fn approval_current(
        &self,
        tx: &mut PgTransaction<'_>,
        local_policy: &LocalAuthPolicy,
    ) -> sqlx::Result<bool> {
        if let Some(id) = self.approval_id {
            let expected_kind = match &self.origin {
                Origin::Local(_) => remembered_consent::OriginKind::Local,
                Origin::Upstream(_) => remembered_consent::OriginKind::Upstream,
                Origin::LegacyUnboundLocal => return Ok(false),
            };
            let approval = remembered_consent::lock_live_for_origin_with_policy(
                tx,
                &self.authority,
                Some(expected_kind),
                Some(id),
                &self.ceiling,
                Some(local_policy),
            )
            .await?;
            if approval.is_none_or(|a| a.expires_at < self.expires_at) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn live(
        &self,
        tx: &mut PgTransaction<'_>,
        environment: Uuid,
        client_id: &str,
        subject: &str,
        publication: Publication<'_>,
    ) -> sqlx::Result<bool> {
        if matches!(self.origin, Origin::LegacyUnboundLocal) {
            return Ok(false);
        }
        let authority = &self.authority;
        if self.client_id != client_id
            || self.subject != subject
            || authority.environment_id != environment
            || !self.matches_authority()
            || !authority.valid(&self.ceiling)
        {
            return Ok(false);
        }
        let registration = &self.binding.registration;
        let Some(current) =
            registration::current(tx, environment, registration.registration_id, true).await?
        else {
            return Ok(false);
        };
        if current.client_id != client_id || current.binding != *registration {
            return Ok(false);
        }
        let active;
        let local_policy = match publication {
            Publication::Runtime(policy) => policy,
            Publication::Native(_) => {
                active = current.policy.effective_local_auth_policy();
                &active
            }
        };
        if let Publication::Native(Some(projection)) = publication {
            if projection.client_id != client_id
                || projection.subject != subject
                || !crate::application_authorization::store::lock_current_in_tx(
                    tx,
                    environment,
                    &current.issuer,
                    projection,
                )
                .await?
            {
                return Ok(false);
            }
        }
        let request = Request {
            target: self.binding.target.clone(),
            scopes: self.ceiling.scopes.clone(),
            privileges: self.ceiling.privileges.clone(),
        };
        let Some(policy) = policy::read(
            tx,
            environment,
            registration.registration_id,
            &request.target,
            true,
        )
        .await?
        else {
            return Ok(false);
        };
        if policy.binding != self.binding
            || !policy::is_current(tx, &current, &policy, &request).await?
        {
            return Ok(false);
        }
        if !self
            .subject_current(tx, &current.issuer, local_policy)
            .await?
        {
            return Ok(false);
        }
        if let Grant::OrganizationOffline { organization } = &authority.grant {
            if !organization_current(tx, authority, organization, &self.ceiling).await? {
                return Ok(false);
            }
        }
        if !self.approval_current(tx, local_policy).await? {
            return Ok(false);
        }
        // Membership, roles and the saved decision can each have waited on a writer.
        // Check the shortest grant deadline with the database clock after those locks.
        sqlx::query_scalar(
            "SELECT $1::bigint > floor(extract(epoch FROM clock_timestamp()))::bigint",
        )
        .bind(self.expires_at)
        .fetch_one(&mut **tx)
        .await
    }
}

async fn organization_current(
    tx: &mut PgTransaction<'_>,
    a: &Authority,
    org: &OrganizationAuthority,
    ceiling: &Ceiling,
) -> sqlx::Result<bool> {
    let roles: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT m.roles FROM aegaeon.authorization_domains d
         JOIN aegaeon.organization_client_bindings b ON b.environment_id=d.environment_id AND b.domain_id=d.id
         JOIN aegaeon.application_organizations o ON o.environment_id=d.environment_id AND o.domain_id=d.id
         JOIN aegaeon.organization_memberships m ON m.environment_id=d.environment_id AND m.domain_id=d.id AND m.organization_id=o.id
         WHERE d.environment_id=$1 AND d.id=$2 AND d.authority_incarnation=$3 AND d.revision=$4
         AND d.enabled AND d.import_operation_id IS NULL AND b.id=$5 AND b.revision=$6 AND b.active AND b.client_registration_id=$7
         AND o.id=$8 AND o.state='active' AND o.grant_generation=$9 AND m.end_user_id=$10 AND m.state='active'
         AND m.incarnation=$11 AND m.grant_generation=$12 FOR SHARE OF d,b,o,m"
    ).bind(a.environment_id).bind(org.domain_id).bind(org.domain_incarnation).bind(org.domain_revision)
        .bind(org.client_binding_id).bind(org.client_binding_revision).bind(a.client_registration_id)
        .bind(org.organization_id).bind(org.organization_generation).bind(a.end_user_id)
        .bind(org.membership_incarnation).bind(org.membership_generation).fetch_optional(&mut **tx).await?;
    let Some(roles) = roles else { return Ok(false) };
    let roles: Vec<String> = serde_json::from_value(roles)
        .map_err(|_| sqlx::Error::Protocol("invalid membership roles".into()))?;
    let rows = sqlx::query(
        "SELECT role_key,version,privileges FROM aegaeon.organization_role_definitions
         WHERE environment_id=$1 AND domain_id=$2 AND role_key=ANY($3) ORDER BY role_key FOR SHARE",
    )
    .bind(a.environment_id)
    .bind(org.domain_id)
    .bind(&roles)
    .fetch_all(&mut **tx)
    .await?;
    let mut versions = BTreeMap::new();
    let mut privileges = BTreeSet::new();
    for row in rows {
        versions.insert(
            row.try_get::<String, _>("role_key")?,
            row.try_get::<i64, _>("version")?,
        );
        let items: Vec<String> = serde_json::from_value(row.try_get("privileges")?)
            .map_err(|_| sqlx::Error::Protocol("invalid role privileges".into()))?;
        privileges.extend(items);
    }
    Ok(versions.len() == roles.len()
        && org.role_versions == versions
        && ceiling.privileges.is_subset(&privileges))
}
