use super::Browser;
use crate::web::{
    local_auth_support::local_auth_response,
    presentation::{escape, fill, text, Page, Presentation},
};
use axum::{
    http::{header::REFERRER_POLICY, HeaderValue, StatusCode},
    response::Response,
};

pub(super) fn form(
    presentation: Presentation<'_>,
    token: &str,
    browser: &Browser,
    return_application: Option<&str>,
) -> Response {
    let messages = presentation.messages();
    let session = if browser.subject().is_some() {
        fill(
            messages.sign_out_guidance,
            &[("cancel", &text(messages.cancel))],
        )
    } else {
        text(messages.no_active_sign_in)
    };
    let destination = return_application.map_or_else(String::new, |client| {
        format!(
            "<dl><dt>{}</dt><dd><bdi>{}</bdi></dd></dl>",
            text(messages.return_application_id),
            escape(client)
        )
    });
    let main = format!(
        r#"<h1>{heading}</h1><p>{session}</p>{destination}
<form method="post" action="/logout/confirm"><input type="hidden" name="transaction" value="{token}">
<div class="actions"><button type="submit" name="decision" value="confirm">{confirm}</button>
<button type="submit" name="decision" value="cancel" class="secondary">{cancel}</button></div></form>"#,
        heading = text(messages.sign_out_heading),
        token = escape(token),
        confirm = text(messages.confirm_sign_out),
        cancel = text(messages.cancel),
    );
    let mut response = local_auth_response(
        StatusCode::OK,
        Page::branded(presentation, messages.sign_out_heading, &main).render_decision(),
    );
    // Keep the real browser's same-origin form Origin while suppressing
    // cross-origin referrers. `no-referrer` produces Origin: null in Chromium.
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    response
}

pub(super) fn cancelled(presentation: Presentation<'_>, browser: &Browser) -> Response {
    let messages = presentation.messages();
    let body = if browser.subject().is_some() {
        messages.sign_out_cancelled
    } else {
        messages.no_active_sign_in
    };
    result(presentation, messages.sign_out_cancelled_heading, body)
}

pub(super) fn signed_out(presentation: Presentation<'_>) -> Response {
    let messages = presentation.messages();
    result(
        presentation,
        messages.signed_out_heading,
        messages.signed_out,
    )
}

fn result(presentation: Presentation<'_>, heading: &str, body: &str) -> Response {
    let main = format!("<h1>{}</h1><p>{}</p>", text(heading), text(body));
    local_auth_response(
        StatusCode::OK,
        Page::branded(presentation, heading, &main).render(),
    )
}
