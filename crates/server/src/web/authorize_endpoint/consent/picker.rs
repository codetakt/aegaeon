//! Server-held selection continuation; choosing an entry is not grant consent.
use super::{
    freshness::{self, Failure},
    organizations, rendering, storage,
};
use crate::organizations::{
    consent::GrantRequest,
    discovery,
    selection::{InvalidSelection, SelectionRequest},
};
use crate::web::presentation::text;
use crate::web::{
    authorize_context::AuthorizeRequestContext, authorize_endpoint::session::AuthorizeSessionState,
    AppState,
};
use axum::{
    http::{header::REFERRER_POLICY, HeaderValue, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const URI: &str = "/authorize/organization-selection";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    version: u8,
    pub authorization: Value,
    created_at: i64,
    cursor: Option<String>,
    page: discovery::Page,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_digest: Option<String>,
}

fn name_digest(names: &BTreeMap<String, String>) -> Result<Option<String>, Response> {
    if names.is_empty() {
        return Ok(None);
    }
    let bytes = serde_json::to_vec(names).map_err(|_| storage::unavailable())?;
    Ok(Some(
        URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(&bytes)),
    ))
}

pub(super) fn now() -> Result<i64, Response> {
    crate::util::now_unix_epoch_secs()
        .ok()
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(storage::unavailable)
}

pub(super) fn decode(value: &Value) -> Result<Pending, Response> {
    let value: Pending = serde_json::from_value(value.clone()).map_err(|_| storage::invalid())?;
    let current = now()?;
    if value.version != 1
        || current < value.created_at
        || current >= value.created_at.saturating_add(300)
    {
        return Err(storage::invalid());
    }
    Ok(value)
}

pub(super) fn request(ctx: &AuthorizeRequestContext) -> Result<SelectionRequest, InvalidSelection> {
    let details = ctx
        .req
        .authorization_details
        .as_ref()
        .ok_or(InvalidSelection)?;
    let request = SelectionRequest::parse(details)?;
    if ctx.req.code_challenge.is_none()
        || ctx.req.code_challenge_method.as_deref() != Some("S256")
        || ctx.req.dpop_jkt.is_none()
        || ctx.req.response_type != "code"
        || (!super::has_prompt(ctx, "consent") && ctx.offline_consent.is_none())
        || !ctx
            .req
            .scope
            .as_deref()
            .is_some_and(|s| s.split(' ').any(|p| p == "offline_access"))
    {
        return Err(InvalidSelection);
    }
    Ok(request)
}

pub(super) async fn page(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    cursor: Option<&str>,
    names: Option<&mut BTreeMap<String, String>>,
) -> Result<discovery::Page, Failure> {
    let request = request(ctx).map_err(|_| storage::invalid())?;
    let owner =
        crate::organizations::request_work::async_store::current_epoch_owner(state.environment_id)
            .map_err(|_| storage::unavailable())?;
    let mut connection = owner
        .connection(&state.db_pool)
        .await
        .map_err(|_| storage::unavailable())?;
    let mut tx = connection
        .begin()
        .await
        .map_err(|_| storage::unavailable())?;
    let (scope, mut page) = discovery::scoped_page(
        &mut tx,
        &discovery::Query {
            environment_id: state.environment_id,
            issuer: &state.issuer,
            client_id: &ctx.req.client_id,
            subject: &session.user_id,
            auth_time: session.auth_time_epoch_secs,
            dpop_jkt: ctx
                .req
                .dpop_jkt
                .as_ref()
                .ok_or_else(storage::invalid)?
                .as_str(),
            audience: &request.locations[0],
            privileges: Some(&request.privileges),
            discovery_audience: None,
            cursor,
        },
    )
    .await
    .map_err(|error| {
        Failure::from_repository(&error, || {
            super::error(
                state,
                ctx,
                "invalid_authorization_details",
                "organization selection is unavailable",
            )
        })
    })?;
    let mut representable = Vec::with_capacity(page.organizations.len());
    for entry in page.organizations {
        if request
            .resolve_if_representable(&entry.identifier, &entry.authority.privileges)
            .map_err(|_| storage::invalid())?
            .is_some()
        {
            representable.push(entry);
        }
    }
    // Keep the repository's cursor after all scanned memberships, including
    // valid choices that cannot fit the explicit grant format.
    page.organizations = representable;
    if let Some(names) = names {
        *names = discovery::picker_names(&mut tx, scope, &page)
            .await
            .map_err(|_| storage::unavailable())?;
    }
    tx.commit().await.map_err(|_| storage::unavailable())?;
    connection.release().await;
    Ok(page)
}

pub(super) async fn prepare(
    state: &AppState,
    ctx: &mut AuthorizeRequestContext,
    session: &AuthorizeSessionState,
) -> Result<Response, Failure> {
    let mut names = BTreeMap::new();
    let pending = Pending {
        version: 1,
        authorization: super::snapshot(ctx).map_err(|_| storage::unavailable())?,
        created_at: now()?,
        cursor: None,
        page: page(state, ctx, session, None, Some(&mut names)).await?,
        name_digest: name_digest(&names)?,
    };
    freshness::consume_login(state, ctx).await?;
    Ok(display(state, ctx, session, &pending, &names).await?)
}

async fn display(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    pending: &Pending,
    names: &BTreeMap<String, String>,
) -> Result<Response, Response> {
    let value = serde_json::to_value(pending).map_err(|_| storage::unavailable())?;
    let token = storage::create(state, session, URI, &value).await?;
    let presentation = ctx.presentation(state);
    let messages = presentation.messages();
    let choices = pending.page.organizations.iter().map(|entry| {
        let name = names
            .get(&entry.identifier)
            .map_or(messages.organization_name_unavailable, String::as_str);
        (name, entry.identifier.as_str())
    });
    Ok(render_picker_response(
        presentation,
        &ctx.req.client_id,
        &token,
        choices,
        pending.page.next_cursor.is_some(),
    ))
}

pub(in crate::web) fn render_picker_response<'a>(
    presentation: crate::web::presentation::Presentation<'_>,
    client_id: &str,
    token: &str,
    choices: impl IntoIterator<Item = (&'a str, &'a str)>,
    has_next: bool,
) -> Response {
    let messages = presentation.messages();
    let mut entries = String::new();
    for (index, (name, identifier)) in choices.into_iter().enumerate() {
        entries.push_str(&format!(
            "<li><button name=\"decision\" value=\"select:{index}\"><strong><bdi>{}</bdi></strong><br>{} <bdi>{}</bdi></button></li>",
            rendering::escape(name), text(messages.organization_id_label), rendering::escape(identifier)
        ));
    }
    if entries.is_empty() {
        entries.push_str(&format!(
            "<li>{}</li>",
            text(messages.no_eligible_organizations)
        ));
    }
    let next = if has_next {
        format!(
            "<button name=\"decision\" value=\"next\" class=\"secondary\">{}</button>",
            text(messages.next_page)
        )
    } else {
        String::new()
    };
    let main = format!(
        "<h1>{heading}</h1><dl><dt>{application}</dt><dd><strong><bdi>{client}</bdi></strong></dd></dl><p>{intro}</p><form method=\"post\" action=\"/auth/consent\"><input type=\"hidden\" name=\"transaction\" value=\"{token}\"><ul class=\"choices\">{entries}</ul><div class=\"actions\">{next}<button name=\"decision\" value=\"deny\" class=\"secondary\">{cancel}</button></div></form>",
        heading = text(messages.select_organization_heading),
        application = text(messages.application_label),
        client = rendering::escape(client_id),
        intro = text(messages.select_organization_intro),
        token = rendering::escape(token),
        cancel = text(messages.cancel),
    );
    let mut response = crate::web::local_auth_support::local_auth_response(
        StatusCode::OK,
        crate::web::presentation::Page::branded(
            presentation,
            messages.select_organization_heading,
            &main,
        )
        .render_decision(),
    );
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    response
}

pub(super) fn valid_action(choice: &str) -> bool {
    choice == "next"
        || choice
            .strip_prefix("select:")
            .is_some_and(|v| !v.is_empty() && v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) enum Selection {
    Page(Response),
    Authorized(
        Box<crate::offline_consent::Dependency>,
        Box<crate::organizations::consent::Consent>,
    ),
}

pub(super) async fn select(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    session: &AuthorizeSessionState,
    stored: &storage::Pending,
    pending: Pending,
    choice: &str,
) -> Result<Selection, Failure> {
    let mut names = BTreeMap::new();
    let current = page(
        state,
        ctx,
        session,
        pending.cursor.as_deref(),
        Some(&mut names),
    )
    .await?;
    if current != pending.page {
        return Err(storage::rejected("organization_selection_authority_changed").into());
    }
    let current_digest = name_digest(&names)?;
    if current_digest != pending.name_digest {
        storage::decide(state, session, stored, "deny").await?;
        let refreshed = Pending {
            name_digest: current_digest,
            ..pending
        };
        return Ok(Selection::Page(
            display(state, ctx, session, &refreshed, &names).await?,
        ));
    }
    if choice == "next" {
        let cursor = pending
            .page
            .next_cursor
            .as_deref()
            .ok_or_else(storage::invalid)?;
        let mut names = BTreeMap::new();
        let next = page(state, ctx, session, Some(cursor), Some(&mut names)).await?;
        storage::decide(state, session, stored, "deny").await?;
        return Ok(Selection::Page(
            display(
                state,
                ctx,
                session,
                &Pending {
                    version: 1,
                    authorization: pending.authorization,
                    created_at: pending.created_at,
                    cursor: Some(cursor.to_owned()),
                    page: next,
                    name_digest: name_digest(&names)?,
                },
                &names,
            )
            .await?,
        ));
    }
    let index: usize = choice
        .strip_prefix("select:")
        .and_then(|v| v.parse().ok())
        .ok_or_else(storage::invalid)?;
    let entry = pending
        .page
        .organizations
        .get(index)
        .ok_or_else(storage::invalid)?;
    let resolved = request(ctx)
        .map_err(|_| storage::invalid())?
        .resolve(&entry.identifier, &entry.authority.privileges)
        .map_err(|_| storage::invalid())?;
    let explicit = GrantRequest::parse(&resolved).map_err(|_| storage::invalid())?;
    let consent =
        organizations::capture_request(state, ctx, session, pending.created_at, &explicit).await?;
    if consent.approval.memberships.values().next() != Some(&entry.authority) {
        return Err(storage::rejected("organization_selection_membership_changed").into());
    }
    // Consume this picker before creating a distinct approval. A storage failure
    // can require restart but cannot replay selection or silently approve a grant.
    storage::decide(state, session, stored, "deny").await?;
    if ctx.offline_consent.is_some() && !super::has_prompt(ctx, "consent") {
        if let super::offline::Outcome::Ready(dep) = super::offline::evaluate(
            state,
            ctx,
            session,
            Some(&consent),
            super::offline::Action::Find,
            None,
        )
        .await?
        {
            return Ok(Selection::Authorized(dep, Box::new(consent.approval)));
        }
    }
    let value = organizations::pack(
        pending.authorization,
        &consent,
        ctx.offline_consent.is_some(),
    )?;
    let token = storage::create(state, session, "/authorize", &value).await?;
    Ok(Selection::Page(rendering::form(
        ctx.presentation(state),
        ctx,
        &token,
        &state.issuer,
        Some(&consent),
        None,
    )))
}
