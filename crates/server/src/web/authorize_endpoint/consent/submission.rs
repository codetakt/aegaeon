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
) -> Result<(String, String), Response> {
    let Form(pairs) = form.map_err(|_| storage::invalid())?;
    if pairs.len() != 2 {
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
    Ok((token[0].1.clone(), choice[0].1.clone()))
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

async fn process(
    state: &AppState,
    headers: &HeaderMap,
    token: &str,
    choice: &str,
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
    let authorization = picker
        .as_ref()
        .map(|selection| &selection.authorization)
        .or_else(|| {
            organization
                .as_ref()
                .map(|envelope| &envelope.authorization)
        })
        .unwrap_or(&pending.snapshot);
    let saved = crate::web::authorization_snapshot::AuthorizationSnapshot::decode(authorization)
        .map_err(|_| storage::invalid())?;
    let mut ctx = build_authorize_input_context(
        state,
        saved.input,
        saved.par_continuation,
        &state.issuer,
        pending.id.to_string(),
        saved
            .locale
            .unwrap_or_else(|| state.presentation_for(headers, None).locale),
    )
    .await?;
    ctx.locale = saved.locale;
    let selected_state = state_for_authorization_observation(state, &ctx.observation);
    let state = &selected_state;
    // Only a consent row already bound to this subject/session may carry the
    // receipt. Do not re-consume its login continuation or trust an HTTP flag.
    ctx.reauthenticated = saved.reauthenticated;
    ctx.reauthentication_session = saved.authentication_session;
    // Rebuilding the context above also revalidates the resolved prompt.
    if !has_prompt(&ctx, "consent")
        || super::snapshot(&ctx).map_err(|_| storage::unavailable())? != *authorization
    {
        return Err(storage::rejected("consent_request_snapshot_mismatch"));
    }
    let mut ctx = ctx.with_browser_locale(state, headers);
    let presentation = ctx.presentation(state);
    let decision = authorize_decide_session(state, headers, &ctx, &state.issuer).await?;
    if decision.needs_login || decision.stepup_required {
        return Err(storage::rejected("consent_reauthentication_required"));
    }
    let session = resolve_authorize_session_state(&decision, &state.issuer).await?;
    if let Some(picker) = picker {
        if choice != "deny" {
            let result =
                super::picker::select(state, &ctx, &session, &pending, picker, choice).await;
            return super::freshness::after_submission(result, state, &ctx, &session, &pending)
                .await;
        }
    }
    match (choice, organization.as_ref()) {
        ("approve", Some(envelope)) => {
            let result =
                super::organizations::approve(state, &ctx, &session, envelope, &pending).await;
            if let Some(form) =
                super::freshness::after_submission(result, state, &ctx, &session, &pending).await?
            {
                return Ok(form);
            }
        }
        ("approve", None) if ctx.req.authorization_details.is_some() => {
            return Err(storage::rejected("organization_consent_snapshot_missing"));
        }
        _ => storage::decide(state, &session, &pending, choice).await?,
    }
    ctx.organization_approval = organization.map(|envelope| envelope.organization);
    let response = if choice == "deny" {
        super::error(
            state,
            &ctx,
            "access_denied",
            "the user denied this authorization",
        )
    } else {
        super::super::finish_authorization(state, ctx, &session).await
    };
    Ok(crate::web::browser_continuation::authorization_response(
        presentation,
        response,
    ))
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
        let (token, choice) = match fields(form) {
            Ok(fields) => fields,
            Err(response) => return response,
        };
        match process(&state, &headers, &token, &choice).await {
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
