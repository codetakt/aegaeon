use super::{web_callback, GrantKind, Registration, Target};
use crate::management::types::{PolicyDocument, PolicySenderConstraint};
use crate::organizations::operators::mutations::delivery::registration::HOSTED_CLIENT_PREFIX;
use crate::runtime_configuration::parse_reviewed_configuration_document;
use serde_json::Value;
use sqlx::{PgTransaction, Row};
use std::collections::BTreeSet;
use uuid::Uuid;

const READ_CLIENT: &str = r#"SELECT c.id AS registration_id, c.client_identifier, c.redirect_uris, c.allowed_scopes,
       rt.environment_id, rt.configuration_version_id, rt.issuer_host, rt.issuer_url,
       rt.configuration_document, rt.accepted_palette_fingerprint, c.offline_consent_revision AS client_revision,
       p.id AS profile_id, p.offline_consent_revision AS profile_revision,
       ep.offline_consent_revision AS environment_revision,
       cv.offline_consent_revision AS configuration_revision, e.offline_consent_revision AS selection_revision
FROM aegaeon.active_runtime_environments rt
JOIN aegaeon.environments e ON e.id=rt.environment_id
JOIN aegaeon.configuration_versions cv ON cv.id=rt.configuration_version_id
JOIN aegaeon.environment_policies ep ON ep.environment_id=rt.environment_id AND ep.configuration_version_id=cv.id
JOIN aegaeon.clients c ON c.environment_id=rt.environment_id AND c.configuration_version_id=cv.id
JOIN aegaeon.oauth_profiles p ON p.environment_id=c.environment_id AND p.configuration_version_id=cv.id
  AND ((c.oauth_profile_id IS NULL AND p.is_default) OR p.id=c.oauth_profile_id)
WHERE rt.environment_id=$1 AND c.id=$2 AND c.status='ACTIVE' AND c.deleted_at IS NULL
  AND c.client_type='CONFIDENTIAL' AND c.dpop_bound_access_tokens IS TRUE
  AND c.token_endpoint_authentication_method IN ('client_secret_basic','client_secret_post','private_key_jwt')
  AND ARRAY['authorization_code','refresh_token']::text[] <@ c.allowed_grant_types
  AND 'offline_access'=ANY(c.allowed_scopes)
  AND p.profile_type='DOWNSTREAM' AND p.status='ACTIVE' AND p.deleted_at IS NULL
  AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp())
  AND p.sender_constrained='DPOP' AND p.require_pkce AND p.enforce_refresh_sender_binding
  AND ARRAY['authorization_code','refresh_token']::text[] <@ p.allowed_grant_types
  AND c.token_endpoint_authentication_method=ANY(p.token_endpoint_auth_methods_allowed)
  AND ep.sender_constrained='DPOP' AND ep.enforce_refresh_sender_binding AND ep.retain_refresh_chain
  AND NOT EXISTS (SELECT FROM aegaeon.dynamic_client_registrations d WHERE d.environment_id=c.environment_id AND d.client_id=c.id)"#;

pub(crate) struct CurrentClient {
    pub(crate) binding: Registration,
    pub(crate) client_id: String,
    pub(crate) allowed_scopes: BTreeSet<String>,
    pub(crate) issuer: String,
    pub(crate) policy: PolicyDocument,
}

/// Read the registration and its auth policy in the very same snapshot as its credentials.
pub(crate) async fn participating(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    registration: Uuid,
) -> sqlx::Result<Option<Registration>> {
    let enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM aegaeon.offline_consent_policies WHERE environment_id=$1 AND client_registration_id=$2 AND enabled)"
    ).bind(environment).bind(registration).fetch_one(&mut **tx).await?;
    if !enabled {
        return Ok(None);
    }
    Ok(current(tx, environment, registration, false)
        .await?
        .map(|c| c.binding))
}

pub(crate) async fn current(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    client: Uuid,
    lock: bool,
) -> sqlx::Result<Option<CurrentClient>> {
    if lock {
        // Management mutations take the environment, then the registration. Acquire
        // both before the projection join can choose a plan touching other rows.
        let environment_row =
            sqlx::query("SELECT id FROM aegaeon.environments WHERE id=$1 FOR SHARE")
                .bind(environment)
                .fetch_optional(&mut **tx)
                .await?;
        if environment_row.is_none() {
            return Ok(None);
        }
        let client_row = sqlx::query(
            "SELECT id FROM aegaeon.clients WHERE environment_id=$1 AND id=$2 FOR SHARE",
        )
        .bind(environment)
        .bind(client)
        .fetch_optional(&mut **tx)
        .await?;
        if client_row.is_none() {
            return Ok(None);
        }
    }
    let sql = READ_CLIENT;
    let locked;
    let query = if lock {
        locked = format!("{sql} FOR SHARE OF rt,e,cv,ep,c,p");
        &locked
    } else {
        sql
    };
    let row = sqlx::query(query)
        .bind(environment)
        .bind(client)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let client_id: String = row.try_get("client_identifier")?;
    let redirects: Vec<String> = row.try_get("redirect_uris")?;
    if client_id.starts_with(HOSTED_CLIENT_PREFIX)
        || redirects.is_empty()
        || !redirects.iter().all(|uri| web_callback(uri))
    {
        return Ok(None);
    }
    let issuer: String = row.try_get("issuer_url")?;
    let host: String = row.try_get("issuer_host")?;
    let document: Value = row.try_get("configuration_document")?;
    let accepted: Option<String> = row.try_get("accepted_palette_fingerprint")?;
    let runtime =
        parse_reviewed_configuration_document(&document, &host, &issuer, accepted.as_deref())
            .map_err(|_| {
                sqlx::Error::Protocol("offline consent runtime policy unavailable".into())
            })?;
    let policy = runtime.policy;
    if !matches!(policy.sender_constraint, PolicySenderConstraint::Dpop)
        || !policy.enforce_refresh_sender_binding
        || !policy.retain_refresh_chain
        || !policy.pkce_required
    {
        return Ok(None);
    }
    let allowed_scopes: Vec<String> = row.try_get("allowed_scopes")?;
    Ok(Some(CurrentClient {
        binding: Registration {
            environment_id: environment,
            registration_id: client,
            configuration_id: row.try_get("configuration_version_id")?,
            selection_revision: row.try_get("selection_revision")?,
            configuration_revision: row.try_get("configuration_revision")?,
            client_revision: row.try_get("client_revision")?,
            profile_id: row.try_get("profile_id")?,
            profile_revision: row.try_get("profile_revision")?,
            environment_revision: row.try_get("environment_revision")?,
        },
        client_id,
        allowed_scopes: allowed_scopes.into_iter().collect(),
        issuer,
        policy,
    }))
}

impl CurrentClient {
    /// Recheck the issuer resource and the client's exact registered Organization audience.
    pub(crate) async fn permits_target(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        privileges: &BTreeSet<String>,
        lock: bool,
    ) -> sqlx::Result<bool> {
        let upstream = crate::resource_audience::upstream_refresh(&self.issuer);
        if target.resource == upstream || target.audience.as_deref() == Some(upstream.as_str()) {
            return Ok(false);
        }
        match (&target.kind, &target.audience) {
            (GrantKind::OidcOffline, None) => Ok(self.policy.oidc_enabled
                && self.policy.oidc_enable_userinfo
                && privileges.is_empty()
                && target.resource == crate::resource_audience::userinfo(&self.issuer)),
            (GrantKind::OrganizationOffline, Some(audience)) => {
                // The consented resource is the source audience for token exchange.
                let source_audience = target.resource.as_str();
                if privileges.is_empty()
                    || !self.policy.token_exchange.rules.iter().any(|rule| {
                        rule.client_id == self.client_id
                            && rule.source_audience == source_audience
                            && &rule.target_audience == audience
                    })
                {
                    return Ok(false);
                }
                let read = "SELECT b.targets FROM aegaeon.organization_client_bindings b
                     JOIN aegaeon.authorization_domain_targets t ON t.environment_id=b.environment_id AND t.domain_id=b.domain_id
                     JOIN aegaeon.authorization_domains d ON d.environment_id=b.environment_id AND d.id=b.domain_id
                     WHERE b.environment_id=$1 AND b.client_registration_id=$2 AND b.active
                       AND d.enabled AND d.import_operation_id IS NULL AND t.audience=$3";
                let locked;
                let query = if lock {
                    locked = format!("{read} FOR SHARE OF b,d,t");
                    &locked
                } else {
                    read
                };
                let registered: Option<Value> = sqlx::query_scalar(query)
                    .bind(self.binding.environment_id)
                    .bind(self.binding.registration_id)
                    .bind(audience)
                    .fetch_optional(&mut **tx)
                    .await?;
                let Some(registered) = registered else {
                    return Ok(false);
                };
                let targets: Vec<
                    crate::organizations::operators::mutations::clients::ClientTarget,
                > = serde_json::from_value(registered).map_err(|_| {
                    sqlx::Error::Protocol("invalid registered Organization consent targets".into())
                })?;
                Ok(targets.iter().any(|t| {
                    &t.audience == audience && privileges.iter().all(|p| t.privileges.contains(p))
                }))
            }
            _ => Ok(false),
        }
    }
}
