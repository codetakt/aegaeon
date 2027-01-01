use super::{error, freshness::Failure, has_prompt, storage};
use crate::organizations::consent::{self, CaptureContext, CapturedConsent, Consent, GrantRequest};
use crate::web::{
    authorize_context::AuthorizeRequestContext, authorize_endpoint::session::AuthorizeSessionState,
    AppState,
};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    version: u8,
    pub authorization: Value,
    pub organization: Consent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain_incarnation: Option<uuid::Uuid>,
}

pub(super) fn unpack(value: &Value) -> Result<Option<Envelope>, Response> {
    if value.get("organization").is_none() {
        return Ok(None);
    }
    let envelope: Envelope =
        serde_json::from_value(value.clone()).map_err(|_| storage::invalid())?;
    if !matches!(
        (
            envelope.version,
            &envelope.name_digest,
            &envelope.domain_incarnation
        ),
        (1, None, None) | (2, Some(_), None) | (3, Some(_), Some(_))
    ) {
        return Err(storage::invalid());
    }
    Ok(Some(envelope))
}

pub(super) async fn prepare(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    snapshot: Value,
) -> Result<(Value, Option<CapturedConsent>), Failure> {
    if ctx.req.authorization_details.is_none() {
        return Ok((snapshot, None));
    }
    let captured_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or_else(storage::unavailable)?;
    let consent = capture(state, ctx, session, captured_at).await?;
    let envelope = pack(snapshot, &consent, ctx.offline_consent.is_some())?;
    Ok((envelope, Some(consent)))
}

pub(super) fn pack(
    authorization: Value,
    consent: &CapturedConsent,
    offline: bool,
) -> Result<Value, Response> {
    let envelope = serde_json::to_value(Envelope {
        version: if offline { 3 } else { 2 },
        domain_incarnation: offline.then_some(consent.domain_incarnation),
        authorization,
        organization: consent.approval.clone(),
        name_digest: Some(name_digest(consent)?),
    })
    .map_err(|_| storage::unavailable())?;
    if serde_json::to_vec(&envelope)
        .map_err(|_| storage::unavailable())?
        .len()
        > 64 * 1024
    {
        return Err(storage::invalid());
    }
    Ok(envelope)
}

fn name_digest(consent: &CapturedConsent) -> Result<String, Response> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let names =
        serde_json::to_vec(&consent.organization_names).map_err(|_| storage::unavailable())?;
    Ok(URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(&names)))
}

pub(super) async fn capture(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    captured_at: i64,
) -> Result<CapturedConsent, Failure> {
    let request = parse_request(state, ctx)?;
    capture_request(state, ctx, session, captured_at, &request).await
}

fn parse_request(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
) -> Result<GrantRequest, Response> {
    let denied = || {
        error(
            state,
            ctx,
            "invalid_authorization_details",
            "organization authorization is unavailable",
        )
    };
    let details = ctx.req.authorization_details.as_ref().ok_or_else(denied)?;
    GrantRequest::parse(details).map_err(|_| denied())
}

pub(super) async fn capture_request(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    captured_at: i64,
    request: &GrantRequest,
) -> Result<CapturedConsent, Failure> {
    capture_form(state, ctx, session, captured_at, request, None)
        .await
        .map(|result| result.captured)
}

struct CaptureResult {
    captured: CapturedConsent,
    replacement: Option<String>,
    offline: Option<super::offline::Outcome>,
}

async fn capture_form(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    captured_at: i64,
    request: &GrantRequest,
    submission: Option<(&Envelope, &storage::Pending, super::offline::Action)>,
) -> Result<CaptureResult, Failure> {
    let denied = || {
        error(
            state,
            ctx,
            "invalid_authorization_details",
            "organization authorization is unavailable",
        )
    };
    let dpop = ctx.req.dpop_jkt.as_ref().ok_or_else(denied)?;
    if ctx.req.response_type != "code"
        || (!has_prompt(ctx, "consent") && ctx.offline_consent.is_none())
        || !ctx
            .req
            .scope
            .as_deref()
            .is_some_and(|s| s.split(' ').any(|p| p == "offline_access"))
        || !state.cfg.security_policy.retain_refresh_chain()
    {
        return Err(denied().into());
    }
    #[cfg(not(test))]
    if session.session_origin == Some(crate::web::auth_session::AuthenticationOrigin::Local)
        && session.local_authentication.is_none()
    {
        return Err(denied().into());
    }
    let admission =
        crate::organizations::request_work::async_store::current_epoch_owner(state.environment_id)
            .map_err(|_| storage::unavailable())?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let mut connection = admission
            .connection(&state.db_pool)
            .await
            .map_err(|_| storage::unavailable())?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| storage::unavailable())?;
        let mut value = consent::capture(
            &mut tx,
            CaptureContext {
                local_policy: &state.cfg.effective_local_auth_policy(),
                environment_id: state.environment_id,
                issuer: &state.issuer,
                client_id: &ctx.req.client_id,
                subject: &session.user_id,
                dpop_jkt: dpop.as_str(),
                auth_time: session.auth_time_epoch_secs,
                captured_at,
                original_authentication: session.original_authentication.as_ref(),
                local_acr: session.session_acr.as_deref(),
                local_authentication: session.local_authentication.as_ref(),
            },
            request,
        )
        .await
        .map_err(|error| Failure::from_repository(&error, denied))?;
        value
            .load_organization_names(&mut tx)
            .await
            .map_err(|_| storage::unavailable())?;
        let decision = decide_capture(&mut tx, state, ctx, session, value, submission).await?;
        tx.commit().await.map_err(|_| storage::unavailable())?;
        connection.release().await;
        Ok(decision)
    })
    .await
    .map_err(|_| storage::unavailable())?;
    result
}

async fn decide_capture(
    tx: &mut sqlx::PgTransaction<'_>,
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    value: CapturedConsent,
    submission: Option<(&Envelope, &storage::Pending, super::offline::Action)>,
) -> Result<CaptureResult, Failure> {
    let mut replacement = None;
    let mut offline = None;
    if let Some((envelope, pending, action)) = submission {
        if value.approval != envelope.organization
            || envelope.domain_incarnation
                != ctx
                    .offline_consent
                    .as_ref()
                    .map(|_| value.domain_incarnation)
        {
            return Err(storage::rejected("organization_consent_authority_changed").into());
        }
        // The captured organization rows remain locked through the consent write.
        if envelope.name_digest.as_ref() == Some(&name_digest(&value)?) {
            if ctx.offline_consent.is_some() {
                offline = Some(
                    super::offline::evaluate_on(tx, state, ctx, session, Some(&value), action)
                        .await?,
                );
            }
            if matches!(offline, Some(super::offline::Outcome::AtCapacity)) {
                replacement = Some(
                    storage::redisplay_on(tx, state, session, pending, &pending.snapshot).await?,
                );
            } else {
                storage::decide_on(tx, state, session, pending, "approve").await?;
            }
        } else {
            let snapshot = pack(
                envelope.authorization.clone(),
                &value,
                ctx.offline_consent.is_some(),
            )?;
            replacement =
                Some(storage::redisplay_on(tx, state, session, pending, &snapshot).await?);
        }
        crate::organizations::request_work::async_store::admit_current_commit()
            .map_err(|_| storage::unavailable())?;
    }
    Ok(CaptureResult {
        captured: value,
        replacement,
        offline,
    })
}

pub(super) async fn approve(
    state: &AppState,
    ctx: &mut AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    envelope: &Envelope,
    pending: &storage::Pending,
    action: super::offline::Action,
) -> Result<Option<Response>, Failure> {
    let saved = &envelope.organization;
    if !saved.support.is_empty() {
        let now = crate::util::now_unix_epoch_secs()
            .ok()
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(storage::unavailable)?;
        let evidence = saved
            .original_authentication
            .as_ref()
            .ok_or_else(|| storage::rejected("organization_support_authentication_missing"))?;
        if now < evidence.auth_time || now - evidence.auth_time >= 300 {
            return Err(storage::rejected("organization_support_authentication_expired").into());
        }
    }
    let request = if let Some(details) = ctx
        .req
        .authorization_details
        .as_ref()
        .filter(|d| crate::organizations::selection::requested(d))
    {
        let request = crate::organizations::selection::SelectionRequest::parse(details)
            .map_err(|_| storage::invalid())?;
        if !request.permits(&serde_json::json!([saved.request]))
            || super::picker::now()? >= saved.captured_at.saturating_add(300)
        {
            return Err(storage::rejected("organization_selection_resolution_mismatch").into());
        }
        // Discovery permission is independently revocable after selection.
        super::picker::page(state, ctx, session, None, None).await?;
        saved.request.clone()
    } else {
        parse_request(state, ctx)?
    };
    let result = capture_form(
        state,
        ctx,
        session,
        saved.captured_at,
        &request,
        Some((envelope, pending, action)),
    )
    .await?;
    match result.offline {
        Some(super::offline::Outcome::Ready(dep)) => ctx.offline_dependency = Some(dep),
        Some(super::offline::Outcome::AtCapacity) => ctx.offline_capacity_reached = true,
        Some(super::offline::Outcome::Missing) => return Err(storage::unavailable().into()),
        None => {}
    }
    let Some(token) = result.replacement else {
        return Ok(None);
    };
    Ok(Some(super::rendering::form(
        ctx.presentation(state),
        ctx,
        &token,
        &state.issuer,
        Some(&result.captured),
        None,
    )))
}
