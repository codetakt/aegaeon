use super::{Authority, Ceiling};
use sqlx::{PgTransaction, Row};
use uuid::Uuid;

mod capacity;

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
    resource_hash, audience_hash, origin_kind, local_authentication
)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,
    now_at, now_at + $25::integer * interval '1 second', sha256(convert_to($5,'UTF8')), sha256(convert_to($6,'UTF8')),
    $26, $27
FROM (SELECT clock_timestamp() AS now_at) observed
RETURNING id";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginKind {
    Local,
    Upstream,
}

impl OriginKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Upstream => "upstream",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginBinding {
    Local(
        crate::local_credentials::LocalCredentialAuthority,
        Option<String>,
    ),
    Upstream,
}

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
    remember_with_origin(
        tx,
        authority,
        &OriginBinding::Upstream,
        ceiling,
        lifetime_seconds,
    )
    .await
}

// Preserve the original flat authority format when the legacy ACR is absent.
#[derive(serde::Serialize, serde::Deserialize)]
struct LocalApproval {
    #[serde(flatten)]
    proof: crate::local_credentials::LocalCredentialAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_acr: Option<String>,
}

async fn effective_policy<'a>(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    runtime: Option<&'a aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
) -> sqlx::Result<std::borrow::Cow<'a, aegaeon_pure::local_auth::policy::LocalAuthPolicy>> {
    match runtime {
        Some(policy) => Ok(std::borrow::Cow::Borrowed(policy)),
        None => Ok(std::borrow::Cow::Owned(
            crate::local_credentials::LocalCredentialAuthority::active_policy_on(tx, environment)
                .await?,
        )),
    }
}

fn decode_local(
    raw: serde_json::Value,
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
) -> Option<crate::local_credentials::LocalCredentialAuthority> {
    let saved: LocalApproval = serde_json::from_value(raw).ok()?;
    saved
        .proof
        .session_satisfies_policy(policy, saved.local_acr.as_deref(), None)
        .then_some(saved.proof)
}

fn encode_origin_binding(
    authority: &Authority,
    origin: &OriginBinding,
) -> sqlx::Result<(&'static str, Option<serde_json::Value>)> {
    match origin {
        OriginBinding::Local(local, acr) => {
            if local.environment_id() != authority.environment_id
                || local.end_user_id() != authority.end_user_id
                || local.identity_revision() != authority.identity_revision
            {
                return Err(invalid());
            }
            let val = serde_json::to_value(LocalApproval {
                proof: local.clone(),
                local_acr: acr.clone(),
            })
            .map_err(|_| invalid())?;
            Ok(("local", Some(val)))
        }
        OriginBinding::Upstream => Ok(("upstream", None)),
    }
}

pub async fn remember_with_origin(
    tx: &mut PgTransaction<'_>,
    authority: &Authority,
    origin: &OriginBinding,
    ceiling: &Ceiling,
    lifetime_seconds: i32,
) -> sqlx::Result<Decision> {
    if !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) || !authority.valid(ceiling) {
        return Err(invalid());
    }
    let (origin_kind, local_json) = encode_origin_binding(authority, origin)?;
    let current = capacity::Current::load(tx, authority).await?;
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
    capacity::prune_expired(tx, env).await?;
    let (retained, upstream_live): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (
            WHERE end_user_id=$2 AND client_registration_id=$3
              AND origin_kind='upstream' AND local_authentication IS NULL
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
    let live = upstream_live
        + current
            .local_count(tx, authority, (LIVE_PER_CLIENT - upstream_live).max(0))
            .await?;
    let previous = sqlx::query(&format!(
        "SELECT id, expires_at>clock_timestamp() AS unexpired, origin_kind, local_authentication
         FROM aegaeon.remembered_consents WHERE {BINDING} FOR UPDATE"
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
    let previous = if let Some(row) = previous {
        Some((
            row.try_get::<Uuid, _>("id")?,
            row.try_get::<bool, _>("unexpired")? && current.row_live(tx, &row).await?,
        ))
    } else {
        None
    };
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
        .bind(origin_kind)
        .bind(local_json)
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
    lock_live_for_origin(tx, authority, None, required_id, requested).await
}

pub async fn lock_live_for_origin(
    tx: &mut PgTransaction<'_>,
    authority: &Authority,
    expected_origin: Option<OriginKind>,
    required_id: Option<Uuid>,
    requested: &Ceiling,
) -> sqlx::Result<Option<Approval>> {
    lock_live_for_origin_with_policy(tx, authority, expected_origin, required_id, requested, None)
        .await
}

pub async fn lock_live_for_origin_with_policy(
    tx: &mut PgTransaction<'_>,
    authority: &Authority,
    expected_origin: Option<OriginKind>,
    required_id: Option<Uuid>,
    requested: &Ceiling,
    local_policy: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
) -> sqlx::Result<Option<Approval>> {
    if !authority.valid(requested) {
        return Ok(None);
    }
    let policy = effective_policy(tx, authority.environment_id, local_policy).await?;
    let policy = policy.as_ref();
    let (kind, org, online_key) = authority.grant.parts();
    // The first clock check skips already-expired rows. The outer check runs
    // after acquiring the share lock, including when its previous holder rolled back.
    let row = sqlx::query(&format!(
        "WITH locked AS MATERIALIZED (
        SELECT id,expires_at,scopes,privileges,origin_kind,local_authentication
        FROM aegaeon.remembered_consents WHERE {BINDING}
        AND origin_kind IN ('local','upstream')
        AND ($24::text IS NULL OR origin_kind=$24)
        AND expires_at>clock_timestamp() AND ($8::uuid IS NULL OR id=$8)
        AND identity_revision=$9 AND client_revision=$10 AND profile_revision=$11 AND policy_id=$12 AND policy_revision=$13
        AND domain_id IS NOT DISTINCT FROM $14 AND domain_incarnation IS NOT DISTINCT FROM $15 AND domain_revision IS NOT DISTINCT FROM $16
        AND client_binding_id IS NOT DISTINCT FROM $17 AND client_binding_revision IS NOT DISTINCT FROM $18
        AND organization_generation IS NOT DISTINCT FROM $19 AND membership_incarnation IS NOT DISTINCT FROM $20
        AND membership_generation IS NOT DISTINCT FROM $21 AND role_versions IS NOT DISTINCT FROM $22
        AND online_sender_key IS NOT DISTINCT FROM $23 FOR SHARE)
        SELECT id,floor(extract(epoch from expires_at))::bigint AS expiry,scopes,privileges,origin_kind,local_authentication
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
    .bind(expected_origin.map(OriginKind::as_str))
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let origin_kind: String = row.try_get("origin_kind")?;
    let local_raw: Option<serde_json::Value> = row.try_get("local_authentication")?;
    match (origin_kind.as_str(), local_raw) {
        ("local", Some(val)) => {
            let Some(local) = decode_local(val, policy) else {
                return Ok(None);
            };
            if local.environment_id() != authority.environment_id
                || local.end_user_id() != authority.end_user_id
                || local.identity_revision() != authority.identity_revision
                || !local
                    .current_under_policy_on(tx, local.subject(), Some(policy), None, true)
                    .await?
            {
                return Ok(None);
            }
        }
        ("upstream", None) => {}
        _ => return Ok(None),
    }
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
    list_with_policy(tx, environment, owner, after, None).await
}

pub async fn list_with_policy(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    after: Option<Uuid>,
    local_policy: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
) -> sqlx::Result<ApprovalPage> {
    let mut items = overview(tx, environment, owner, after, None, local_policy).await?;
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
    get_with_policy(tx, environment, owner, id, None).await
}

pub async fn get_with_policy(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    id: Uuid,
    local_policy: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
) -> sqlx::Result<Option<Overview>> {
    Ok(
        overview(tx, environment, owner, None, Some(id), local_policy)
            .await?
            .pop(),
    )
}

async fn overview(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    owner: Uuid,
    after: Option<Uuid>,
    id: Option<Uuid>,
    local_policy: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
) -> sqlx::Result<Vec<Overview>> {
    let policy = effective_policy(tx, environment, local_policy).await?;
    let policy = policy.as_ref();
    let current_subject: Option<String> = sqlx::query_scalar(
        "SELECT subject FROM aegaeon.end_users WHERE environment_id=$1 AND id=$2",
    )
    .bind(environment)
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?;
    let mut collected = Vec::with_capacity(PAGE_SIZE + 1);
    let mut cursor = after;
    loop {
        let rows = sqlx::query(
            "SELECT r.id, c.client_identifier, r.grant_kind, r.token_resource, r.rar_audience,
                    r.organization_id, r.scopes, r.privileges,
                    floor(extract(epoch from r.expires_at))::bigint AS expiry,
                    r.origin_kind, r.local_authentication
             FROM aegaeon.remembered_consents r JOIN aegaeon.clients c
               ON c.id=r.client_registration_id AND c.environment_id=r.environment_id
             WHERE r.environment_id=$1 AND r.end_user_id=$2 AND ($3::uuid IS NULL OR r.id>$3)
               AND ($4::uuid IS NULL OR r.id=$4)
               AND r.origin_kind IN ('local','upstream')
               AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
             ORDER BY r.id LIMIT $5",
        )
        .bind(environment)
        .bind(owner)
        .bind(cursor)
        .bind(id)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        let exhausted = rows.len() <= PAGE_SIZE;
        let mut parsed = Vec::with_capacity(rows.len());
        let mut local_candidates: Vec<(usize, crate::local_credentials::LocalCredentialAuthority)> =
            Vec::new();
        for row in rows {
            let item = Overview {
                id: row.try_get("id")?,
                client_identifier: row.try_get("client_identifier")?,
                grant_kind: row.try_get("grant_kind")?,
                token_resource: row.try_get("token_resource")?,
                rar_audience: row.try_get("rar_audience")?,
                organization_id: row.try_get("organization_id")?,
                scopes: row.try_get("scopes")?,
                privileges: row.try_get("privileges")?,
                expires_at: row.try_get("expiry")?,
            };
            cursor = Some(item.id);
            let origin_kind: String = row.try_get("origin_kind")?;
            let local_raw: Option<serde_json::Value> = row.try_get("local_authentication")?;
            match (origin_kind.as_str(), local_raw) {
                ("upstream", None) => parsed.push((item, None)),
                ("local", Some(val)) => {
                    if let Some(local) = decode_local(val, policy) {
                        if local.environment_id() == environment
                            && local.end_user_id() == owner
                            && current_subject.as_deref() == Some(local.subject())
                        {
                            let idx = parsed.len();
                            parsed.push((item, Some(idx)));
                            local_candidates.push((idx, local));
                        }
                    }
                }
                _ => {}
            }
        }
        let live_locals = resolve_live_local_indices(
            tx,
            environment,
            Some(policy),
            current_subject.as_deref(),
            &local_candidates,
        )
        .await?;
        for (item, local_idx) in parsed {
            if local_idx.is_none_or(|idx| live_locals.contains(&idx)) {
                collected.push(item);
                if collected.len() > PAGE_SIZE {
                    return Ok(collected);
                }
            }
        }
        if exhausted || id.is_some() {
            break;
        }
    }
    Ok(collected)
}

async fn resolve_live_local_indices(
    tx: &mut PgTransaction<'_>,
    environment: Uuid,
    local_policy: Option<&aegaeon_pure::local_auth::policy::LocalAuthPolicy>,
    shared_subject: Option<&str>,
    local_candidates: &[(usize, crate::local_credentials::LocalCredentialAuthority)],
) -> sqlx::Result<std::collections::HashSet<usize>> {
    let Some(subject) = shared_subject else {
        return Ok(std::collections::HashSet::new());
    };
    let policy_map =
        local_policy.map(|policy| std::collections::HashMap::from([(environment, policy.clone())]));
    Ok(
        crate::local_credentials::LocalCredentialAuthority::current_inventory_rows_with_policy(
            tx,
            subject,
            policy_map.as_ref(),
            local_candidates,
        )
        .await?
        .into_iter()
        .collect(),
    )
}
