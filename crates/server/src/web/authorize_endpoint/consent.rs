//! Explicit per-request consent. Issuer APIs continue to accept already-authorized grants.
mod freshness;
mod offline;
mod organizations;
mod picker;
mod rendering;
mod storage;
mod submission;

use super::super::{authorize_context::AuthorizeRequestContext, AppState};
use super::session::AuthorizeSessionState;
use axum::response::Response;
use freshness::Failure;
use serde_json::Value;

#[cfg(test)]
pub(in crate::web) use picker::render_picker_response;
#[cfg(test)]
pub(in crate::web) use rendering::offline_disclosure;
pub(in crate::web) use submission::submit;

fn has_prompt(ctx: &AuthorizeRequestContext, value: &str) -> bool {
    ctx.prompt.contains(value)
}

fn error(state: &AppState, ctx: &AuthorizeRequestContext, code: &str, message: &str) -> Response {
    super::super::authorize_error_response(
        super::issue::authorize_error_context(
            state,
            &ctx.req,
            ctx.response_mode,
            &state.issuer,
            ctx.state_for_echo.as_deref(),
            ctx.presentation(state).locale,
        ),
        code,
        Some(message),
    )
}

fn snapshot(ctx: &AuthorizeRequestContext) -> Result<Value, serde_json::Error> {
    super::super::authorization_snapshot::AuthorizationSnapshot::encode(ctx)
}

pub(super) async fn prepare(
    state: &AppState,
    ctx: &mut AuthorizeRequestContext,
    session: &AuthorizeSessionState,
) -> Result<Option<Response>, Response> {
    match prepare_interaction(state, ctx, session).await {
        Ok(value) => Ok(value),
        Err(Failure::StaleAuthentication) => Err(freshness::retry(state, ctx, session, None).await),
        Err(Failure::Response(response)) => {
            freshness::consume_login(state, ctx).await?;
            Err(response)
        }
    }
}

async fn hosted_account(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
) -> Result<Option<(String, i64)>, Failure> {
    let hosted = super::hosted::authorization(state, ctx, session)
        .await
        .map_err(|e| {
            if e == crate::web::hosted_oauth::Error::Unavailable {
                storage::unavailable()
            } else {
                error(
                    state,
                    ctx,
                    "access_denied",
                    "invitation authorization unavailable",
                )
            }
        })?;
    Ok(if let Some(flow) = hosted {
        let (_, account) = crate::web::hosted_oauth::account(state, &session.user_id)
            .await
            .map_err(|_| storage::unavailable())?;
        let now =
            i64::try_from(crate::util::now_unix_epoch_secs().map_err(|_| storage::unavailable())?)
                .map_err(|_| storage::unavailable())?;
        Some((account, flow.deadline.saturating_sub(now)))
    } else {
        None
    })
}

fn omit_offline_scope(ctx: &mut AuthorizeRequestContext) {
    if let Some(scope) = &ctx.req.scope {
        ctx.req.scope = Some(
            scope
                .split(' ')
                .filter(|s| *s != "offline_access")
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
}

async fn prepare_interaction(
    state: &AppState,
    ctx: &mut AuthorizeRequestContext,
    session: &AuthorizeSessionState,
) -> Result<Option<Response>, Failure> {
    ctx.offline_terms = offline::terms(state, ctx, session).await?;
    let hosted_display = hosted_account(state, ctx, session).await?;
    if ctx
        .req
        .authorization_details
        .as_ref()
        .is_some_and(crate::organizations::selection::requested)
    {
        if has_prompt(ctx, "none") {
            return Err(error(
                state,
                ctx,
                "interaction_required",
                "organization selection requires interaction",
            )
            .into());
        }
        if picker::request(ctx).is_err() {
            return Err(error(
                state,
                ctx,
                "invalid_authorization_details",
                "explicit organization consent is required",
            )
            .into());
        }
        return picker::prepare(state, ctx, session).await.map(Some);
    }
    // Requests outside the opted-in profile retain the explicit consent flow.
    // Requested scopes and an authenticated browser session are not consent.
    if ctx.req.authorization_details.is_some()
        && ((!has_prompt(ctx, "consent") && ctx.offline_consent.is_none())
            || ctx.req.response_type != "code")
    {
        return Err(error(
            state,
            ctx,
            "invalid_authorization_details",
            "explicit organization consent is required",
        )
        .into());
    }
    if (!has_prompt(ctx, "consent") && ctx.offline_consent.is_none())
        || ctx.req.response_type != "code"
    {
        omit_offline_scope(ctx);
        freshness::consume_login(state, ctx).await?;
        return Ok(None);
    }
    let snapshot = snapshot(ctx).map_err(|_| storage::unavailable())?;
    let (snapshot, organization) = organizations::prepare(state, ctx, session, snapshot).await?;
    if ctx.offline_consent.is_some() && !has_prompt(ctx, "consent") {
        match offline::evaluate(
            state,
            ctx,
            session,
            organization.as_ref(),
            offline::Action::Find,
            None,
        )
        .await?
        {
            offline::Outcome::Ready(dep) => {
                ctx.offline_dependency = Some(dep);
                ctx.organization_approval = organization.map(|o| o.approval);
                freshness::consume_login(state, ctx).await?;
                return Ok(None);
            }
            offline::Outcome::Missing if has_prompt(ctx, "none") => {
                return Err(error(
                    state,
                    ctx,
                    "consent_required",
                    "offline permission requires consent",
                )
                .into())
            }
            offline::Outcome::Missing => {}
            offline::Outcome::AtCapacity => return Err(storage::unavailable().into()),
        }
    }
    freshness::consume_login(state, ctx).await?;
    let token = storage::create(state, session, "/authorize", &snapshot).await?;
    Ok(Some(rendering::form(
        ctx.presentation(state),
        ctx,
        &token,
        &state.issuer,
        organization.as_ref(),
        hosted_display
            .as_ref()
            .map(|(account, seconds)| (account.as_str(), session.user_id.as_str(), *seconds)),
    )))
}
