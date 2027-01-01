//! Server-side decisions for an operator-enabled offline authorization.
use super::{error, storage, AuthorizeRequestContext, AuthorizeSessionState};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::offline_consent::{
    policy, qualifying_request, registration, Binding, Dependency, GrantKind, Request,
};
use crate::organizations::consent::CapturedConsent;
use crate::remembered_consent::{self, Authority, Ceiling, Grant, OrganizationAuthority};
use crate::web::AppState;
use axum::{http::StatusCode, response::Response};
use sqlx::PgTransaction;

fn changed(state: &AppState, ctx: &AuthorizeRequestContext) -> Response {
    error(
        state,
        ctx,
        "access_denied",
        "offline permission or account changed",
    )
}

async fn current(
    tx: &mut PgTransaction<'_>,
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    binding: &Binding,
) -> Result<(Request, policy::Conditions), Response> {
    let request = qualifying_request(
        &state.issuer,
        &ctx.req.response_type,
        ctx.req.scope.as_deref(),
        ctx.req.resource.as_deref(),
        ctx.req.authorization_details.as_ref(),
    )
    .ok_or_else(|| changed(state, ctx))?;
    if state.environment_id != binding.registration.environment_id
        || request.target != binding.target
    {
        return Err(changed(state, ctx));
    }
    let id = binding.registration.registration_id;
    let client = registration::current(tx, state.environment_id, id, true)
        .await
        .map_err(|_| storage::unavailable())?
        .ok_or_else(|| changed(state, ctx))?;
    let policy = policy::read(tx, state.environment_id, id, &binding.target, true)
        .await
        .map_err(|_| storage::unavailable())?
        .ok_or_else(|| changed(state, ctx))?;
    if &policy.binding != binding
        || client.client_id != ctx.req.client_id
        || !policy::is_current(tx, &client, &policy, &request)
            .await
            .map_err(|_| storage::unavailable())?
    {
        return Err(changed(state, ctx));
    }
    Ok((request, policy.conditions))
}

pub(super) async fn terms(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
) -> Result<Option<policy::Conditions>, super::Failure> {
    let Some(binding) = &ctx.offline_consent else {
        return Ok(None);
    };
    let mut conn = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| storage::unavailable())?;
    let mut tx = conn.begin().await.map_err(|_| storage::unavailable())?;
    let (_, conditions) = current(&mut tx, state, ctx, binding).await?;
    // Check authentication before deciding whether a picker or consent is needed.
    // The same owner is locked again in the eventual publication transaction.
    let sid = session
        .session_id
        .as_deref()
        .ok_or(super::Failure::StaleAuthentication)?;
    signed_in_owner(&mut tx, state, session, sid)
        .await?
        .ok_or(super::Failure::StaleAuthentication)?;
    tx.commit().await.map_err(|_| storage::unavailable())?;
    conn.release().await;
    Ok(Some(conditions))
}

#[derive(Clone, Copy)]
pub(super) enum Action {
    Find,
    Once,
    Remember,
}

pub(super) enum Outcome {
    Ready(Box<Dependency>),
    Missing,
    AtCapacity,
}

fn selected_organization(
    captured: &CapturedConsent,
    binding: &Binding,
    request: &Request,
    owner: uuid::Uuid,
    revision: i64,
) -> Result<(Grant, std::collections::BTreeSet<String>, i64), Response> {
    let c = &captured.approval;
    if c.memberships.len() != 1
        || !c.support.is_empty()
        || c.user_id != owner
        || c.identity_revision != revision
        || c.client_registration_id != binding.registration.registration_id
        || c.scope.environment_id != binding.registration.environment_id
    {
        return Err(storage::rejected("offline_organization_authority_changed"));
    }
    let (id, m) = c
        .memberships
        .first_key_value()
        .ok_or_else(|| storage::rejected("offline_organization_authority_changed"))?;
    let [selection] = c.request.organizations.as_slice() else {
        return Err(storage::rejected("offline_organization_authority_changed"));
    };
    let privileges: std::collections::BTreeSet<_> = selection.privileges.iter().cloned().collect();
    if !privileges.is_subset(&request.privileges) || !privileges.is_subset(&m.privileges) {
        return Err(storage::rejected("offline_organization_authority_changed"));
    }
    let expires_at = c
        .captured_at
        .checked_add(86400)
        .ok_or_else(storage::unavailable)?;
    let organization = OrganizationAuthority {
        organization_id: *id,
        rar_audience: binding
            .target
            .audience
            .clone()
            .ok_or_else(storage::invalid)?,
        domain_id: c.scope.domain_id,
        domain_incarnation: captured.domain_incarnation,
        domain_revision: c.domain_revision,
        client_binding_id: c.client_binding_id,
        client_binding_revision: c.client_binding_revision,
        organization_generation: m.organization_generation,
        membership_incarnation: m.incarnation,
        membership_generation: m.grant_generation,
        role_versions: m.role_versions.clone(),
    };
    Ok((
        Grant::OrganizationOffline { organization },
        privileges,
        expires_at,
    ))
}

async fn signed_in_owner(
    tx: &mut PgTransaction<'_>,
    state: &AppState,
    session: &AuthorizeSessionState,
    sid: &str,
) -> Result<Option<(uuid::Uuid, crate::offline_consent::Origin, i64, i64)>, Response> {
    let (owner, origin) =
        match crate::web::saved_permissions::browser_authority(state, tx, sid).await {
            Ok(owner) => owner,
            Err(StatusCode::UNAUTHORIZED) => return Ok(None),
            Err(_) => return Err(storage::unavailable()),
        };
    let identity: Option<(i64,i64)> = sqlx::query_as(
        r#"SELECT organization_identity_revision, floor(extract(epoch FROM clock_timestamp()))::bigint FROM aegaeon.end_users
        WHERE environment_id=$1 AND id=$2 AND subject=$3 COLLATE "C" AND status='ACTIVE'
        AND organization_reauthentication_after<$4 FOR SHARE"#,
    )
    .bind(state.environment_id)
    .bind(owner)
    .bind(&session.user_id)
    .bind(session.auth_time_epoch_secs)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| storage::unavailable())?;
    Ok(identity.map(|(revision, clock)| (owner, origin, revision, clock)))
}

pub(super) async fn evaluate_on(
    tx: &mut PgTransaction<'_>,
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    organization: Option<&CapturedConsent>,
    action: Action,
) -> Result<Outcome, Response> {
    let binding = ctx.offline_consent.as_ref().ok_or_else(storage::invalid)?;
    let (request, conditions) = current(tx, state, ctx, binding).await?;
    let sid = session
        .session_id
        .as_deref()
        .ok_or_else(|| changed(state, ctx))?;
    let (owner, origin, revision, clock) = signed_in_owner(tx, state, session, sid)
        .await?
        .ok_or_else(|| changed(state, ctx))?;
    let mut expires_at = clock
        .checked_add(
            i64::try_from(state.cfg.token_runtime().refresh_token_ttl_secs())
                .map_err(|_| storage::unavailable())?,
        )
        .ok_or_else(storage::unavailable)?;
    let (grant, privileges) = match (organization, binding.target.kind) {
        (None, GrantKind::OidcOffline) => (Grant::OidcOffline, request.privileges),
        (Some(captured), GrantKind::OrganizationOffline) => {
            let (grant, privileges, deadline) =
                selected_organization(captured, binding, &request, owner, revision)?;
            expires_at = expires_at.min(deadline);
            (grant, privileges)
        }
        _ => return Err(changed(state, ctx)),
    };
    let r = &binding.registration;
    let authority = Authority {
        environment_id: r.environment_id,
        end_user_id: owner,
        identity_revision: revision,
        client_registration_id: r.registration_id,
        client_revision: r.client_revision,
        profile_revision: r.profile_revision,
        policy_id: binding.policy_id,
        policy_revision: binding.policy_revision,
        token_resource: binding.target.resource.clone(),
        grant,
    };
    let ceiling = Ceiling {
        scopes: request.scopes,
        privileges,
    };
    let dep = Dependency {
        local_acr: session
            .local_authentication
            .as_ref()
            .and(session.session_acr.as_ref())
            .cloned(),
        origin,
        binding: binding.clone(),
        authority,
        ceiling,
        subject: session.user_id.clone(),
        client_id: ctx.req.client_id.clone(),
        sender: ctx.req.dpop_jkt.clone().ok_or_else(storage::invalid)?,
        approval_id: None,
        auth_time: session.auth_time_epoch_secs,
        expires_at,
    };
    let active_local_policy = state.cfg.effective_local_auth_policy();
    if !dep
        .live_with_policy(
            tx,
            state.environment_id,
            &ctx.req.client_id,
            &session.user_id,
            &active_local_policy,
        )
        .await
        .map_err(|_| storage::unavailable())?
    {
        return Err(changed(state, ctx));
    }
    let result = apply_decision(
        tx,
        dep,
        action,
        conditions.lifetime_seconds,
        &active_local_policy,
    )
    .await?;
    if matches!(&result, Outcome::Ready(_))
        && crate::web::saved_permissions::browser_owner(state, tx, sid)
            .await
            .map_err(|s| {
                if s == StatusCode::SERVICE_UNAVAILABLE {
                    storage::unavailable()
                } else {
                    changed(state, ctx)
                }
            })?
            != owner
    {
        return Err(changed(state, ctx));
    }
    Ok(result)
}

async fn apply_decision(
    tx: &mut PgTransaction<'_>,
    mut dep: Dependency,
    action: Action,
    lifetime_seconds: i32,
    active_local_policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
) -> Result<Outcome, Response> {
    let (origin_kind, origin_binding) = match &dep.origin {
        crate::offline_consent::Origin::Local(local) => (
            remembered_consent::OriginKind::Local,
            remembered_consent::OriginBinding::Local((**local).clone(), dep.local_acr.clone()),
        ),
        crate::offline_consent::Origin::Upstream(_) => (
            remembered_consent::OriginKind::Upstream,
            remembered_consent::OriginBinding::Upstream,
        ),
        crate::offline_consent::Origin::LegacyUnboundLocal => return Err(storage::invalid()),
    };
    let approval = match action {
        Action::Once => return Ok(Outcome::Ready(Box::new(dep))),
        Action::Find => None,
        Action::Remember => {
            match remembered_consent::remember_with_origin(
                tx,
                &dep.authority,
                &origin_binding,
                &dep.ceiling,
                lifetime_seconds,
            )
            .await
            .map_err(|_| storage::unavailable())?
            {
                remembered_consent::Decision::AtCapacity => return Ok(Outcome::AtCapacity),
                remembered_consent::Decision::Remembered(id) => Some(id),
            }
        }
    };
    let approval = remembered_consent::lock_live_for_origin_with_policy(
        tx,
        &dep.authority,
        Some(origin_kind),
        approval,
        &dep.ceiling,
        Some(active_local_policy),
    )
    .await
    .map_err(|_| storage::unavailable())?;
    let Some(approval) = approval else {
        return if matches!(action, Action::Find) {
            Ok(Outcome::Missing)
        } else {
            Err(storage::unavailable())
        };
    };
    dep.approval_id = Some(approval.id);
    dep.expires_at = dep.expires_at.min(approval.expires_at);
    Ok(Outcome::Ready(Box::new(dep)))
}

/// For ordinary OIDC submissions, consume the form and save the approval together.
/// An Organizations form uses its existing capture transaction and calls evaluate_on there.
pub(super) async fn evaluate(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    organization: Option<&CapturedConsent>,
    action: Action,
    pending: Option<&storage::Pending>,
) -> Result<Outcome, Response> {
    let mut conn = AdmittedConnection::acquire(&state.db_pool)
        .await
        .map_err(|_| storage::unavailable())?;
    let mut tx = conn.begin().await.map_err(|_| storage::unavailable())?;
    let result = evaluate_on(&mut tx, state, ctx, session, organization, action).await?;
    if let (Some(form), Outcome::Ready(_)) = (pending, &result) {
        storage::decide_on(&mut tx, state, session, form, "approve").await?;
    }
    crate::organizations::request_work::async_store::admit_current_commit()
        .map_err(|_| storage::unavailable())?;
    tx.commit().await.map_err(|_| storage::unavailable())?;
    conn.release().await;
    Ok(result)
}
