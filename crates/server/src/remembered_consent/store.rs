use super::{Authority, Ceiling};
use sqlx::{PgTransaction, Row};
use uuid::Uuid;

const LIVE_PER_CLIENT: i64 = 64;
const RETAINED_PER_ENVIRONMENT: i64 = 100_000;
const PAGE_SIZE: usize = 64;
pub const MAX_LIFETIME_SECONDS: i32 = 30 * 24 * 60 * 60;

const INSERT_APPROVAL: &str = "
INSERT INTO aegaeon.remembered_consents (
    environment_id, end_user_id, client_registration_id, grant_kind, token_resource,
    rar_audience, organization_id, identity_revision, client_revision, profile_revision,
    policy_id, policy_revision, scopes, privileges, domain_id, domain_incarnation, domain_revision,
    client_binding_id, client_binding_revision, organization_generation, membership_incarnation,
    membership_generation, role_versions, online_sender_key, approved_at, expires_at,
    resource_hash, audience_hash
)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,
    now_at, now_at + $25::integer * interval '1 second', sha256(convert_to($5,'UTF8')), sha256(convert_to($6,'UTF8'))
FROM (SELECT clock_timestamp() AS now_at) observed
RETURNING id";

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Remembered(Uuid),
    AtCapacity,
}

#[derive(Debug)]
pub struct Approval {
    pub id: Uuid,
    pub expires_at: i64,
    pub ceiling: Ceiling,
}

#[derive(Debug, serde::Serialize)]
pub struct Overview {
    pub id: Uuid,
    pub client_identifier: String,
    pub grant_kind: String,
    pub token_resource: String,
    pub rar_audience: Option<String>,
    pub organization_id: Option<Uuid>,
    pub scopes: Vec<String>,
    pub privileges: Vec<String>,
    pub expires_at: i64,
}

fn invalid() -> sqlx::Error {
    sqlx::Error::Protocol("invalid remembered consent authority".into())
}

const BINDING: &str = "environment_id=$1 AND end_user_id=$2 AND client_registration_id=$3
    AND grant_kind=$4 AND resource_hash=sha256(convert_to($5,'UTF8')) AND token_resource=$5
    AND audience_hash IS NOT DISTINCT FROM sha256(convert_to($6,'UTF8'))
    AND rar_audience IS NOT DISTINCT FROM $6 AND organization_id IS NOT DISTINCT FROM $7
    AND revoked_at IS NULL";

/// Insert or replace in the caller's issuance transaction. On a quota refusal
/// the existing decision remains usable. The caller may offer a one-time grant.
pub async fn remember(
    tx: &mut PgTransaction<'_>,
    authority: &Authority,
    ceiling: &Ceiling,
    lifetime_seconds: i32,
) -> sqlx::Result<Decision> {
    if !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) || !authority.valid(ceiling) {
        return Err(invalid());
    }
    let (kind, org, online_key) = authority.grant.parts();
    let env = authority.environment_id;
    // An actual row write also serializes repeatable-read transactions: a stale
    // snapshot cannot pass the capacity check after a concurrent admission.
    sqlx::query(
        "INSERT INTO aegaeon.remembered_consent_admission(environment_id) VALUES($1)
        ON CONFLICT(environment_id) DO UPDATE SET environment_id=EXCLUDED.environment_id",
    )
    .bind(env)
    .execute(&mut **tx)
    .await?;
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
    let (retained, live): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (
            WHERE end_user_id=$2 AND client_registration_id=$3
              AND revoked_at IS NULL AND expires_at>clock_timestamp())
         FROM aegaeon.remembered_consents WHERE environment_id=$1",
    )
    .bind(env)
    .bind(authority.end_user_id)
    .bind(authority.client_registration_id)
    .fetch_one(&mut **tx)
    .await?;
    if retained >= RETAINED_PER_ENVIRONMENT {
        return Ok(Decision::AtCapacity);
    }
    let previous: Option<(Uuid, bool)> = sqlx::query_as(&format!(
        "SELECT id, expires_at>clock_timestamp() FROM aegaeon.remembered_consents
         WHERE {BINDING} FOR UPDATE"
    ))
    .bind(env)
    .bind(authority.end_user_id)
    .bind(authority.client_registration_id)
    .bind(kind)
    .bind(&authority.token_resource)
    .bind(org.map(|o| &o.rar_audience))
    .bind(org.map(|o| o.organization_id))
    .fetch_optional(&mut **tx)
    .await?;
    if live >= LIVE_PER_CLIENT && !previous.is_some_and(|(_, live)| live) {
        return Ok(Decision::AtCapacity);
    }
    if let Some((id, _)) = previous {
        revoke(tx, env, authority.end_user_id, id).await?;
    }
    let scopes: Vec<_> = ceiling.scopes.iter().cloned().collect();
    let privileges: Vec<_> = ceiling.privileges.iter().cloned().collect();
    let id = sqlx::query_scalar(INSERT_APPROVAL)
        .bind(env)
        .bind(authority.end_user_id)
        .bind(authority.client_registration_id)
        .bind(kind)
        .bind(&authority.token_resource)
        .bind(org.map(|o| &o.rar_audience))
        .bind(org.map(|o| o.organization_id))
        .bind(authority.identity_revision)
        .bind(authority.client_revision)
        .bind(authority.profile_revision)
        .bind(authority.policy_id)
        .bind(authority.policy_revision)
        .bind(scopes)
        .bind(privileges)
        .bind(org.map(|o| o.domain_id))
        .bind(org.map(|o| o.domain_incarnation))
        .bind(org.map(|o| o.domain_revision))
        .bind(org.map(|o| o.client_binding_id))
        .bind(org.map(|o| o.client_binding_revision))
        .bind(org.map(|o| o.organization_generation))
        .bind(org.map(|o| o.membership_incarnation))
        .bind(org.map(|o| o.membership_generation))
        .bind(org.map(|o| sqlx::types::Json(&o.role_versions)))
        .bind(online_key)
        .bind(lifetime_seconds)
        .fetch_one(&mut **tx)
        .await?;
    Ok(Decision::Remembered(id))
}

/// Lock the exact durable incarnation when publishing a grant or checking a
/// dependent token. Missing, expired, replaced and withdrawn rows are inactive.
pub async fn lock_live(
    tx: &mut PgTransaction<'_>,
    authority: &Authority,
    required_id: Option<Uuid>,
    requested: &Ceiling,
) -> sqlx::Result<Option<Approval>> {
    if !authority.valid(requested) {
        return Ok(None);
    }
    let (kind, org, online_key) = authority.grant.parts();
    // The first clock check skips already-expired rows. The outer check runs
    // after acquiring the share lock, including when its previous holder rolled back.
    let row = sqlx::query(&format!(
        "WITH locked AS MATERIALIZED (
        SELECT id,expires_at,scopes,privileges FROM aegaeon.remembered_consents WHERE {BINDING}
        AND expires_at>clock_timestamp() AND ($8::uuid IS NULL OR id=$8)
        AND identity_revision=$9 AND client_revision=$10 AND profile_revision=$11 AND policy_id=$12 AND policy_revision=$13
        AND domain_id IS NOT DISTINCT FROM $14 AND domain_incarnation IS NOT DISTINCT FROM $15 AND domain_revision IS NOT DISTINCT FROM $16
        AND client_binding_id IS NOT DISTINCT FROM $17 AND client_binding_revision IS NOT DISTINCT FROM $18
        AND organization_generation IS NOT DISTINCT FROM $19 AND membership_incarnation IS NOT DISTINCT FROM $20
        AND membership_generation IS NOT DISTINCT FROM $21 AND role_versions IS NOT DISTINCT FROM $22
        AND online_sender_key IS NOT DISTINCT FROM $23 FOR SHARE)
        SELECT id,floor(extract(epoch from expires_at))::bigint AS expiry,scopes,privileges
        FROM locked WHERE expires_at>clock_timestamp()"))
    .bind(authority.environment_id)
    .bind(authority.end_user_id)
    .bind(authority.client_registration_id)
    .bind(kind)
    .bind(&authority.token_resource)
    .bind(org.map(|o| &o.rar_audience))
    .bind(org.map(|o| o.organization_id))
    .bind(required_id)
    .bind(authority.identity_revision)
    .bind(authority.client_revision)
    .bind(authority.profile_revision)
    .bind(authority.policy_id)
    .bind(authority.policy_revision)
    .bind(org.map(|o| o.domain_id))
    .bind(org.map(|o| o.domain_incarnation))
    .bind(org.map(|o| o.domain_revision))
    .bind(org.map(|o| o.client_binding_id))
    .bind(org.map(|o| o.client_binding_revision))
    .bind(org.map(|o| o.organization_generation))
    .bind(org.map(|o| o.membership_incarnation))
    .bind(org.map(|o| o.membership_generation))
    .bind(org.map(|o| sqlx::types::Json(&o.role_versions)))
    .bind(online_key)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let ceiling = Ceiling {
        scopes: row
            .try_get::<Vec<String>, _>("scopes")?
            .into_iter()
            .collect(),
        privileges: row
            .try_get::<Vec<String>, _>("privileges")?
            .into_iter()
            .collect(),
    };
    if !ceiling.covers(requested) {
        return Ok(None);
    }
    Ok(Some(Approval {
        id: row.try_get("id")?,
        expires_at: row.try_get("expiry")?,
        ceiling,
    }))
}

pub async fn revoke(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    approval: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE aegaeon.remembered_consents SET revoked_at=clock_timestamp()
        WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND revoked_at IS NULL",
    )
    .bind(environment)
    .bind(owner)
    .bind(approval)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

pub struct ApprovalPage {
    pub items: Vec<Overview>,
    pub next_after: Option<Uuid>,
}

/// Keyset pagination across a user's registrations.
pub async fn list(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    after: Option<Uuid>,
) -> sqlx::Result<ApprovalPage> {
    let mut items = overview(tx, environment, owner, after, None).await?;
    let next_after = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items.last().map(|item| item.id)
    } else {
        None
    };
    Ok(ApprovalPage { items, next_after })
}

pub async fn get(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Overview>> {
    Ok(overview(tx, environment, owner, None, Some(id))
        .await?
        .pop())
}

async fn overview(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    after: Option<Uuid>,
    id: Option<Uuid>,
) -> sqlx::Result<Vec<Overview>> {
    let rows = sqlx::query(
        "SELECT r.id, c.client_identifier, r.grant_kind, r.token_resource, r.rar_audience,
                r.organization_id, r.scopes, r.privileges, floor(extract(epoch from r.expires_at))::bigint AS expiry
         FROM aegaeon.remembered_consents r JOIN aegaeon.clients c
           ON c.id=r.client_registration_id AND c.environment_id=r.environment_id
         WHERE r.environment_id=$1 AND r.end_user_id=$2 AND ($3::uuid IS NULL OR r.id>$3)
           AND ($4::uuid IS NULL OR r.id=$4) AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
         ORDER BY r.id LIMIT $5",
    )
    .bind(environment)
    .bind(owner)
    .bind(after)
    .bind(id)
    .bind(PAGE_SIZE as i64 + 1)
    .fetch_all(&mut **tx)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Overview {
                id: row.try_get("id")?,
                client_identifier: row.try_get("client_identifier")?,
                grant_kind: row.try_get("grant_kind")?,
                token_resource: row.try_get("token_resource")?,
                rar_audience: row.try_get("rar_audience")?,
                organization_id: row.try_get("organization_id")?,
                scopes: row.try_get("scopes")?,
                privileges: row.try_get("privileges")?,
                expires_at: row.try_get("expiry")?,
            })
        })
        .collect()
}
