use super::*;
use crate::web::presentation::{escape, Page};
use std::fmt::Write as _;

pub(super) fn page(p: Presentation<'_>, status: StatusCode, body: &str) -> Response {
    let mut response = super::super::local_auth_support::restricted_html_response(
        status,
        Page::new(p, p.messages().saved_title, body).render_decision(),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    response
}

pub(super) fn error(p: Presentation<'_>, status: StatusCode) -> Response {
    let m = p.messages();
    let message = match status {
        StatusCode::UNAUTHORIZED => m.saved_sign_in,
        StatusCode::NOT_FOUND => m.saved_missing,
        StatusCode::SERVICE_UNAVAILABLE => m.local_temporarily_unavailable,
        _ => m.local_invalid_request,
    };
    page(
        p,
        status,
        &format!(
            "<h1>{}</h1><p>{}</p>",
            escape(m.saved_title),
            escape(message)
        ),
    )
}

fn details(p: Presentation<'_>, r: &approvals::Overview) -> String {
    let m = p.messages();
    let coverage = if r.grant_kind == "organization_online" {
        m.saved_online
    } else {
        m.saved_offline
    };
    let mut html = format!("<p>{}</p><dl>", escape(coverage));
    let expiration = time::OffsetDateTime::from_unix_timestamp(r.expires_at).map_or_else(
        |_| format!("Unix {}", r.expires_at),
        |date| format!("{} {:02}:{:02}", date.date(), date.hour(), date.minute()),
    );
    let permissions = r
        .scopes
        .iter()
        .chain(&r.privileges)
        .map(|value| format!("<li><bdi>{}</bdi></li>", escape(value)))
        .collect::<String>();
    for (key, value) in [
        (m.application_label, Some(r.client_identifier.clone())),
        (m.resource_label, Some(r.token_resource.clone())),
        (m.saved_audience, r.rar_audience.clone()),
        (
            m.saved_organization,
            r.organization_id.map(|v| v.to_string()),
        ),
        (m.saved_expires, Some(expiration)),
    ] {
        if let Some(value) = value {
            let _ = write!(
                html,
                "<dt>{}</dt><dd><bdi>{}</bdi></dd>",
                escape(key),
                escape(&value)
            );
        }
    }
    let _ = write!(
        html,
        "<dt>{}</dt><dd><ul>{permissions}</ul></dd></dl>",
        escape(m.saved_permissions)
    );
    html
}

pub(super) fn list(p: Presentation<'_>, approvals: &approvals::ApprovalPage) -> Response {
    let m = p.messages();
    let mut html = format!("<h1>{}</h1>", escape(m.saved_title));
    if approvals.items.is_empty() {
        let _ = write!(html, "<p>{}</p>", escape(m.saved_empty));
    }
    for item in &approvals.items {
        let _ = write!(
            html,
            "<section>{}<a href=\"{PATH}/{}\">{}</a></section>",
            details(p, item),
            item.id,
            escape(m.saved_revoke)
        );
    }
    if let Some(after) = approvals.next_after {
        let _ = write!(
            html,
            "<a href=\"{PATH}?after={}\">{}</a>",
            after,
            escape(m.saved_next)
        );
    }
    page(p, StatusCode::OK, &html)
}

pub(super) fn confirm(
    p: Presentation<'_>,
    r: &approvals::Overview,
    token: &str,
    tag: &str,
) -> Response {
    let m = p.messages();
    let html=format!("<h1>{}</h1>{}<p>{}</p><form method=\"post\" action=\"{PATH}/{}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><input type=\"hidden\" name=\"confirmation\" value=\"{}\"><button type=\"submit\">{}</button></form><a href=\"{PATH}\">{}</a>",
        escape(m.saved_confirm),details(p,r),escape(m.saved_effect),r.id,escape(token),escape(tag),escape(m.saved_revoke),escape(m.saved_back));
    let mut response = page(p, StatusCode::OK, &html);
    super::super::append_csrf_cookie(&mut response, COOKIE, "/", token);
    response
}

pub(super) fn revoked(p: Presentation<'_>) -> Response {
    let m = p.messages();
    page(
        p,
        StatusCode::OK,
        &format!(
            "<h1>{}</h1><a href=\"{PATH}\">{}</a>",
            escape(m.saved_revoked),
            escape(m.saved_back)
        ),
    )
}
