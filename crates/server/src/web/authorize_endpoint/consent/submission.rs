use super::super::session::{authorize_decide_session, resolve_authorize_session_state};
use super::{has_prompt, storage};
use crate::web::{
    authorize_context::{build_authorize_input_context, state_for_authorization_observation},
    form_helpers::auth_session_cookie,
    AppState,
};
use axum::{
    extract::{rejection::FormRejection, Form, State},
    http::HeaderMap,
    response::Response,
};
use tracing::Instrument;

fn fields(
    form: Result<Form<Vec<(String, String)>>, FormRejection>,
) -> Result<(String, String, bool), Response> {
    let Form(pairs) = form.map_err(|_| storage::invalid())?;
    let remember = pairs
        .iter()
        .filter(|(name, _)| name == "remember")
        .collect::<Vec<_>>();
    if !(remember.is_empty() || (remember.len() == 1 && remember[0].1 == "yes"))
        || pairs.len() != 2 + remember.len()
    {
        return Err(storage::invalid());
    }
    let token = pairs
        .iter()
        .filter(|(k, _)| k == "transaction")
        .collect::<Vec<_>>();
    let choice = pairs
        .iter()
        .filter(|(k, _)| k == "decision")
        .collect::<Vec<_>>();
    if token.len() != 1 || choice.len() != 1 {
        return Err(storage::invalid());
    }
    if token[0].1.len() != 43
        || !token[0]
            .1
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || !(matches!(choice[0].1.as_str(), "approve" | "deny")
            || super::picker::valid_action(&choice[0].1))
    {
        return Err(storage::invalid());
    }
    Ok((
        token[0].1.clone(),
        choice[0].1.clone(),
        !remember.is_empty(),
    ))
}

async fn pending_for_browser(
    state: &AppState,
    headers: &HeaderMap,
    token: &str,
) -> Result<storage::Pending, Response> {
    let origin = crate::util::single_header_str(headers, "origin")
        .map_err(|_| storage::rejected("consent_origin_malformed"))?;
    let expected = url::Url::parse(&state.issuer)
        .map_err(|_| storage::unavailable())?
        .origin()
        .ascii_serialization();
    if origin != Some(expected.as_str()) {
        return Err(storage::rejected("consent_origin_missing_or_mismatched"));
    }
    let sid = auth_session_cookie(headers)
        .map_err(|_| storage::rejected("consent_session_cookie_malformed"))?
        .ok_or_else(|| storage::rejected("consent_session_cookie_missing"))?;
    let browser = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.clone())
        .await
        .map_err(|_| storage::unavailable())?
        .ok_or_else(|| storage::rejected("consent_session_unavailable"))?;
    storage::load(state, &sid, &browser.user_id, token).await
}

async fn restore_context(
    state: &AppState,
    headers: &HeaderMap,
    authorization: &serde_json::Value,
    id: uuid::Uuid,
) -> Result<crate::web::authorize_context::AuthorizeRequestContext, Response> {
    let saved = crate::web::authorization_snapshot::AuthorizationSnapshot::decode(authorization)
        .map_err(|_| storage::invalid())?;
    let mut ctx = build_authorize_input_context(
        state,
        saved.input,
        saved.par_continuation,
        &state.issuer,
        id.to_string(),
        saved
            .locale
            .unwrap_or_else(|| state.presentation_for(headers, None).locale),
    )
    .await?;
    ctx.locale = saved.locale;
    // Only a consent row already bound to this subject/session may carry the
    // receipt. Do not re-consume its login continuation or trust an HTTP flag.
    ctx.reauthenticated = saved.reauthenticated;
    ctx.reauthentication_session = saved.authentication_session;
    // Rebuilding the context above also revalidates the resolved prompt.
    if (!has_prompt(&ctx, "consent") && ctx.offline_consent.is_none())
        || super::snapshot(&ctx).map_err(|_| storage::unavailable())? != *authorization
    {
        return Err(storage::rejected("consent_request_snapshot_mismatch"));
    }
    Ok(ctx)
}

async fn process(
    state: &AppState,
    headers: &HeaderMap,
    token: &str,
    choice: &str,
    remember: bool,
) -> Result<Response, Response> {
    let pending = pending_for_browser(state, headers, token).await?;
    let picker = if pending.uri == super::picker::URI {
        Some(super::picker::decode(&pending.snapshot)?)
    } else if pending.uri == "/authorize" {
        None
    } else {
        return Err(storage::invalid());
    };
    if (picker.is_none() && !matches!(choice, "approve" | "deny"))
        || (picker.is_some() && choice == "approve")
    {
        return Err(storage::invalid());
    }
    let organization = if picker.is_none() {
        super::organizations::unpack(&pending.snapshot)?
    } else {
        None
    };
    let authorization = match (&picker, &organization) {
        (Some(selection), _) => &selection.authorization,
        (_, Some(envelope)) => &envelope.authorization,
        _ => &pending.snapshot,
    };
    let ctx = restore_context(state, headers, authorization, pending.id).await?;
    if remember && (ctx.offline_consent.is_none() || picker.is_some()) {
        return Err(storage::rejected("consent_request_snapshot_mismatch"));
    }
    let selected_state = state_for_authorization_observation(state, &ctx.observation);
    let state = &selected_state;
    let mut ctx = ctx.with_browser_locale(state, headers);
    let decision = authorize_decide_session(state, headers, &ctx, &state.issuer).await?;
    if decision.needs_login || decision.stepup_required {
        return Err(storage::rejected("consent_reauthentication_required"));
    }
    let session = resolve_authorize_session_state(&decision, &state.issuer).await?;
    ctx.offline_terms = super::freshness::after_submission(
        super::offline::terms(state, &ctx, &session).await,
        state,
        &ctx,
        &session,
        &pending,
    )
    .await?;
    let presentation = ctx.presentation(state);
    if let Some(selection) = picker.filter(|_| choice != "deny") {
        return select(state, ctx, &session, &pending, selection, choice).await;
    }
    let action = if remember {
        super::offline::Action::Remember
    } else {
        super::offline::Action::Once
    };
    if choice == "deny" {
        storage::decide(state, &session, &pending, "deny").await?;
        let denied = super::error(
            state,
            &ctx,
            "access_denied",
            "the user denied this authorization",
        );
        return Ok(crate::web::browser_continuation::authorization_response(
            presentation,
            denied,
        ));
    }
    if let Some(form) = approve(
        state,
        &mut ctx,
        &session,
        organization.as_ref(),
        &pending,
        action,
        token,
    )
    .await?
    {
        return Ok(form);
    }
    ctx.organization_approval = organization.map(|envelope| envelope.organization);
    let response = super::super::finish_authorization(state, ctx, &session).await;
    Ok(crate::web::browser_continuation::authorization_response(
        presentation,
        response,
    ))
}

async fn select(
    state: &AppState,
    mut ctx: crate::web::authorize_context::AuthorizeRequestContext,
    session: &super::super::session::AuthorizeSessionState,
    pending: &storage::Pending,
    selection: super::picker::Pending,
    choice: &str,
) -> Result<Response, Response> {
    let presentation = ctx.presentation(state);
    let result = super::picker::select(state, &ctx, session, pending, selection, choice).await;
    match super::freshness::after_submission(result, state, &ctx, session, pending).await? {
        super::picker::Selection::Page(response) => Ok(response),
        super::picker::Selection::Authorized(dep, org) => {
            ctx.offline_dependency = Some(dep);
            ctx.organization_approval = Some(*org);
            let response = super::super::finish_authorization(state, ctx, session).await;
            Ok(crate::web::browser_continuation::authorization_response(
                presentation,
                response,
            ))
        }
    }
}

async fn approve(
    state: &AppState,
    ctx: &mut crate::web::authorize_context::AuthorizeRequestContext,
    session: &super::super::session::AuthorizeSessionState,
    organization: Option<&super::organizations::Envelope>,
    pending: &storage::Pending,
    action: super::offline::Action,
    token: &str,
) -> Result<Option<Response>, Response> {
    if let Some(envelope) = organization {
        let result =
            super::organizations::approve(state, ctx, session, envelope, pending, action).await;
        return super::freshness::after_submission(result, state, ctx, session, pending).await;
    }
    if ctx.req.authorization_details.is_some() {
        return Err(storage::rejected("organization_consent_snapshot_missing"));
    }
    if ctx.offline_consent.is_none() {
        storage::decide(state, session, pending, "approve").await?;
        return Ok(None);
    }
    match super::offline::evaluate(state, ctx, session, None, action, Some(pending)).await? {
        super::offline::Outcome::Ready(dep) => {
            ctx.offline_dependency = Some(dep);
            Ok(None)
        }
        super::offline::Outcome::AtCapacity => {
            ctx.offline_capacity_reached = true;
            Ok(Some(super::rendering::form(
                ctx.presentation(state),
                ctx,
                token,
                &state.issuer,
                None,
                None,
            )))
        }
        super::offline::Outcome::Missing => Err(storage::unavailable()),
    }
}

pub(in crate::web) async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<Vec<(String, String)>>, FormRejection>,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    let request_id = uuid::Uuid::new_v4().to_string();
    let mut response = async {
        let (token, choice, remember) = match fields(form) {
            Ok(fields) => fields,
            Err(response) => return response,
        };
        match process(&state, &headers, &token, &choice, remember).await {
            Ok(response) | Err(response) => response,
        }
    }
    .instrument(tracing::warn_span!("authorization_consent", request_id = %request_id))
    .await;
    if let Ok(value) = axum::http::HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}
