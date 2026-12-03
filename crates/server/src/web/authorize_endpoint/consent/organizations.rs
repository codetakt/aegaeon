use super::{error, has_prompt, storage};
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
}

pub(super) fn unpack(value: &Value) -> Result<Option<Envelope>, Response> {
    if value.get("organization").is_none() {
        return Ok(None);
    }
    let envelope: Envelope =
        serde_json::from_value(value.clone()).map_err(|_| storage::invalid())?;
    if !matches!(
        (envelope.version, &envelope.name_digest),
        (1, None) | (2, Some(_))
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
) -> Result<(Value, Option<CapturedConsent>), Response> {
    if ctx.req.authorization_details.is_none() {
        return Ok((snapshot, None));
    }
    let captured_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or_else(storage::unavailable)?;
    let consent = capture(state, ctx, session, captured_at).await?;
    let envelope = pack(snapshot, &consent)?;
    Ok((envelope, Some(consent)))
}

pub(super) fn pack(authorization: Value, consent: &CapturedConsent) -> Result<Value, Response> {
    let envelope = serde_json::to_value(Envelope {
        version: 2,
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
) -> Result<CapturedConsent, Response> {
    let denied = || {
        error(
            state,
            ctx,
            "invalid_authorization_details",
            "organization authorization is unavailable",
        )
    };
    let details = ctx.req.authorization_details.as_ref().ok_or_else(denied)?;
    let request = GrantRequest::parse(details).map_err(|_| denied())?;
    capture_request(state, ctx, session, captured_at, &request).await
}

pub(super) async fn capture_request(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    captured_at: i64,
    request: &GrantRequest,
) -> Result<CapturedConsent, Response> {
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
        || !has_prompt(ctx, "consent")
        || !ctx
            .req
            .scope
            .as_deref()
            .is_some_and(|s| s.split(' ').any(|p| p == "offline_access"))
        || !state.cfg.security_policy.retain_refresh_chain()
    {
        return Err(denied());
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
                environment_id: state.environment_id,
                issuer: &state.issuer,
                client_id: &ctx.req.client_id,
                subject: &session.user_id,
                dpop_jkt: dpop.as_str(),
                auth_time: session.auth_time_epoch_secs,
                captured_at,
                original_authentication: session.original_authentication.as_ref(),
            },
            request,
        )
        .await
        .map_err(|e| match e {
            crate::organizations::repository::RepositoryError::Authority(_) => denied(),
            _ => storage::unavailable(),
        })?;
        value
            .load_organization_names(&mut tx)
            .await
            .map_err(|_| storage::unavailable())?;
        tx.commit().await.map_err(|_| storage::unavailable())?;
        connection.release().await;
        Ok(value)
    })
    .await
    .map_err(|_| storage::unavailable())?;
    result
}

pub(super) async fn recheck(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    envelope: &Envelope,
    pending: &storage::Pending,
) -> Result<Option<Response>, Response> {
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
            return Err(storage::rejected(
                "organization_support_authentication_expired",
            ));
        }
    }
    let current = if let Some(details) = ctx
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
            return Err(storage::rejected(
                "organization_selection_resolution_mismatch",
            ));
        }
        // Discovery permission is independently revocable after selection.
        super::picker::page(state, ctx, session, None).await?;
        capture_request(state, ctx, session, saved.captured_at, &saved.request).await?
    } else {
        capture(state, ctx, session, saved.captured_at).await?
    };
    if current.approval != *saved {
        return Err(storage::rejected("organization_consent_authority_changed"));
    }
    if envelope.name_digest.as_ref() == Some(&name_digest(&current)?) {
        return Ok(None);
    }
    let snapshot = pack(envelope.authorization.clone(), &current)?;
    let token = storage::redisplay(state, session, pending, &snapshot).await?;
    Ok(Some(super::rendering::form(
        ctx.presentation(state),
        ctx,
        &token,
        &state.issuer,
        Some(&current),
        None,
    )))
}
