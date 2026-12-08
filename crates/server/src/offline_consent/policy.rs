use super::{registration::CurrentClient, Binding, GrantKind, Registration, Target};
use serde::{Deserialize, Serialize};
use sqlx::{PgTransaction, Row};
use std::collections::BTreeSet;
use uuid::Uuid;

const ENABLE_POLICY: &str = r#"INSERT INTO aegaeon.offline_consent_policies AS existing(
    environment_id,configuration_version_id,configuration_revision,selection_revision,
    client_registration_id,client_revision,profile_id,profile_revision,environment_revision,
    grant_kind,token_resource,rar_audience,resource_hash,audience_hash,
    condition_reference,condition_description,allowed_scopes,allowed_privileges,lifetime_seconds,enabled
) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,sha256(convert_to($11,'UTF8')),sha256(convert_to($12,'UTF8')),
    $13,$14,$15,$16,$17,true)
ON CONFLICT(environment_id,client_registration_id,grant_kind,resource_hash,audience_hash)
DO UPDATE SET enabled=true, revision=existing.revision+1,
    configuration_version_id=EXCLUDED.configuration_version_id, configuration_revision=EXCLUDED.configuration_revision,
    selection_revision=EXCLUDED.selection_revision, client_revision=EXCLUDED.client_revision, profile_id=EXCLUDED.profile_id,
    profile_revision=EXCLUDED.profile_revision, environment_revision=EXCLUDED.environment_revision,
    condition_reference=EXCLUDED.condition_reference, condition_description=EXCLUDED.condition_description,
    allowed_scopes=EXCLUDED.allowed_scopes, allowed_privileges=EXCLUDED.allowed_privileges, lifetime_seconds=EXCLUDED.lifetime_seconds
WHERE existing.revision=$18 AND existing.token_resource=EXCLUDED.token_resource AND existing.rar_audience IS NOT DISTINCT FROM EXCLUDED.rar_audience
RETURNING id,revision"#;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Conditions {
    pub(crate) reference: String,
    pub(crate) description: String,
    pub(crate) scopes: BTreeSet<String>,
    pub(crate) privileges: BTreeSet<String>,
    #[serde(default = "default_lifetime_seconds")]
    pub(crate) lifetime_seconds: i32,
}

const fn default_lifetime_seconds() -> i32 {
    30 * 24 * 60 * 60
}

impl Conditions {
    pub(crate) fn valid_for(&self, client: &CurrentClient, target: &Target) -> bool {
        let text = |s: &str, max: usize| {
            !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };
        text(&self.reference, 256)
            && text(&self.description, 2048)
            && text(&target.resource, 2048)
            && target.audience.as_ref().is_none_or(|s| text(s, 2048))
            && (1..=default_lifetime_seconds()).contains(&self.lifetime_seconds)
            && self.scopes.len() <= 256
            && self.scopes.contains("offline_access")
            && self
                .scopes
                .iter()
                .all(|s| s.len() <= 256 && crate::oauth_scope::is_scope_token(s))
            && self.scopes.is_subset(&client.allowed_scopes)
            && self.privileges.len() <= crate::organizations::MAX_PRIVILEGES
            && self
                .privileges
                .iter()
                .all(|s| crate::organizations::valid_key(s))
            && !self.privileges.contains("organization.members.manage")
            && !self.privileges.contains("organization.invitations.issue")
            && match target.kind {
                GrantKind::OidcOffline => {
                    target.audience.is_none()
                        && self.privileges.is_empty()
                        && self.scopes.contains("openid")
                }
                GrantKind::OrganizationOffline => {
                    target.audience.is_some() && !self.privileges.is_empty()
                }
            }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Policy {
    pub(crate) binding: Binding,
    pub(crate) conditions: Conditions,
    pub(crate) enabled: bool,
}

pub(crate) async fn read(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    client: Uuid,
    target: &Target,
    lock: bool,
) -> sqlx::Result<Option<Policy>> {
    let base = "SELECT * FROM aegaeon.offline_consent_policies
         WHERE environment_id=$1 AND client_registration_id=$2 AND grant_kind=$3
           AND resource_hash=sha256(convert_to($4,'UTF8')) AND token_resource=$4
           AND audience_hash IS NOT DISTINCT FROM sha256(convert_to($5,'UTF8')) AND rar_audience IS NOT DISTINCT FROM $5";
    let locked;
    let sql = if lock {
        locked = format!("{base} FOR SHARE");
        &locked
    } else {
        base
    };
    sqlx::query(sql)
        .bind(environment)
        .bind(client)
        .bind(target.kind.as_str())
        .bind(&target.resource)
        .bind(&target.audience)
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| {
            let scopes: Vec<String> = r.try_get("allowed_scopes")?;
            let privileges: Vec<String> = r.try_get("allowed_privileges")?;
            Ok(Policy {
                binding: Binding {
                    registration: Registration {
                        environment_id: environment,
                        registration_id: client,
                        configuration_id: r.try_get("configuration_version_id")?,
                        configuration_revision: r.try_get("configuration_revision")?,
                        selection_revision: r.try_get("selection_revision")?,
                        client_revision: r.try_get("client_revision")?,
                        profile_id: r.try_get("profile_id")?,
                        profile_revision: r.try_get("profile_revision")?,
                        environment_revision: r.try_get("environment_revision")?,
                    },
                    policy_id: r.try_get("id")?,
                    policy_revision: r.try_get("revision")?,
                    target: target.clone(),
                },
                conditions: Conditions {
                    reference: r.try_get("condition_reference")?,
                    description: r.try_get("condition_description")?,
                    scopes: scopes.into_iter().collect(),
                    privileges: privileges.into_iter().collect(),
                    lifetime_seconds: r.try_get("lifetime_seconds")?,
                },
                enabled: r.try_get("enabled")?,
            })
        })
        .transpose()
}

/// The caller serializes policy mutations on the registration. Zero is the
/// creation precondition. Every explicit replacement gets a new revision.
pub(crate) async fn enable(
    tx: &mut PgTransaction<'_>,
    registration: &Registration,
    target: &Target,
    conditions: &Conditions,
    expected: i64,
) -> sqlx::Result<Option<(Uuid, i64)>> {
    let scopes: Vec<_> = conditions.scopes.iter().cloned().collect();
    let privileges: Vec<_> = conditions.privileges.iter().cloned().collect();
    let prior = read(
        tx,
        registration.environment_id,
        registration.registration_id,
        target,
        true,
    )
    .await?;
    if prior.as_ref().map_or(0, |p| p.binding.policy_revision) != expected {
        return Ok(None);
    }
    sqlx::query_as(ENABLE_POLICY)
        .bind(registration.environment_id)
        .bind(registration.configuration_id)
        .bind(registration.configuration_revision)
        .bind(registration.selection_revision)
        .bind(registration.registration_id)
        .bind(registration.client_revision)
        .bind(registration.profile_id)
        .bind(registration.profile_revision)
        .bind(registration.environment_revision)
        .bind(target.kind.as_str())
        .bind(&target.resource)
        .bind(&target.audience)
        .bind(&conditions.reference)
        .bind(&conditions.description)
        .bind(scopes)
        .bind(privileges)
        .bind(conditions.lifetime_seconds)
        .bind(expected)
        .fetch_optional(&mut **tx)
        .await
}

pub(crate) async fn withdraw(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    client: Uuid,
    policy: Uuid,
    expected: i64,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar("UPDATE aegaeon.offline_consent_policies
        SET enabled=false,revision=revision+1 WHERE id=$1 AND environment_id=$2 AND client_registration_id=$3
        AND revision=$4 AND enabled RETURNING revision")
       .bind(policy).bind(environment).bind(client).bind(expected).fetch_optional(&mut **tx).await
}

/// Hold all participating rows until the caller publishes or completes the protected decision.
pub(crate) async fn is_current(
    tx: &mut PgTransaction<'_>,
    client: &CurrentClient,
    policy: &Policy,
    request: &super::Request,
) -> sqlx::Result<bool> {
    let binding = &policy.binding;
    if !policy.enabled
        || request.target != binding.target
        || !request.scopes.is_subset(&policy.conditions.scopes)
        || !request.privileges.is_subset(&policy.conditions.privileges)
    {
        return Ok(false);
    }
    if binding.registration != client.binding
        || !policy.conditions.valid_for(client, &request.target)
    {
        return Ok(false);
    }
    client
        .permits_target(tx, &request.target, &request.privileges, true)
        .await
}
