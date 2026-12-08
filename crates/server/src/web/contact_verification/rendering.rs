use super::*;
use crate::web::local_auth_support::restricted_html_response;
use crate::web::presentation::{fill, text, Page};
use axum::http::{header, HeaderValue};

pub(super) fn result(
    presentation: Presentation<'_>,
    status: StatusCode,
    message: LocalMessage,
) -> Response {
    restricted_html_response(
        status,
        super::super::render_local_result_page(
            Presentation {
                assets: None,
                ..presentation
            },
            LocalMessage::ContactTitle,
            message,
            None,
        ),
    )
}

pub(super) fn form(
    presentation: Presentation<'_>,
    action: Action,
    operation: Option<Uuid>,
    token: &str,
) -> Result<Response, ContactError> {
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(unavailable());
    }
    let messages = presentation.messages();
    let operation = operation.map_or_else(String::new, |id| id.to_string());
    let (heading, extra, button) = match action {
        Action::Begin => (
            messages.contact_begin_heading,
            format!(
                r#"<label for="address">{}</label><input id="address" type="email" name="address" maxlength="254" autocomplete="email" required>"#,
                text(messages.contact_address)
            ),
            messages.contact_send,
        ),
        Action::Verify => (
            messages.contact_verify_heading,
            format!(
                r#"<label for="proof">{}</label><input id="proof" name="proof" minlength="43" maxlength="43" autocomplete="off" required>"#,
                text(messages.contact_code)
            ),
            messages.contact_verify,
        ),
        Action::Status => (
            messages.contact_status_heading,
            String::new(),
            messages.contact_status,
        ),
    };
    let body = format!(
        r#"<h1>{heading}</h1>
<p>{keep}</p>
<form class="local-login" method="post" action="{path}">
  <input type="hidden" name="csrf_token" value="{token}">
  <label for="operation">{reference}</label>
  <input id="operation" name="operation" value="{operation}" minlength="36" maxlength="36" required>
  {extra}
  <label for="password">{password}</label>
  <input id="password" type="password" name="password" autocomplete="current-password" required>
  <button type="submit">{submit}</button>
</form>
<p><a href="/auth/contact/verify">{enter}</a> · <a href="/auth/contact/status">{status}</a></p>"#,
        heading = text(heading),
        keep = text(messages.contact_keep_reference),
        path = action.path(),
        reference = text(messages.contact_reference),
        password = text(messages.contact_password),
        submit = text(button),
        enter = text(messages.contact_enter_code),
        status = text(messages.contact_status),
    );
    let mut response = restricted_html_response(
        StatusCode::OK,
        Page::new(presentation, heading, &body).render_decision(),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300",
            action.csrf_cookie()
        ))
        .map_err(|_| unavailable())?,
    );
    Ok(response)
}

pub(super) fn requested(
    presentation: Presentation<'_>,
    challenge: &verification::Challenge,
) -> Response {
    let id = challenge.id;
    let messages = presentation.messages();
    let reference = format!("<code>{id}</code>");
    let body = format!(
        r#"<h1>{heading}</h1>
<p>{queued}</p><p>{instructions}</p>
<p><a href="/auth/contact/verify?operation={id}">{enter}</a> · <a href="/auth/contact/status?operation={id}">{status}</a></p>"#,
        heading = text(messages.contact_check_email),
        queued = fill(messages.contact_queued, &[("reference", &reference)]),
        instructions = text(messages.contact_return),
        enter = text(messages.contact_enter_code),
        status = text(messages.contact_check_operation),
    );
    restricted_html_response(
        StatusCode::ACCEPTED,
        Page::new(presentation, messages.contact_requested, &body).render_decision(),
    )
}
