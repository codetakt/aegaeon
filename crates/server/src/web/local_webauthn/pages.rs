use super::super::{
    hosted_page,
    local_auth_support::local_auth_response,
    presentation::{escape, Messages, Page, Presentation},
};
use super::*;
use std::fmt::Write;

pub(in crate::web) fn login_choice(
    ui: Presentation<'_>,
    to: Option<&str>,
    acr: Option<&str>,
    token: &str,
    offer_password: bool,
) -> String {
    let m = ui.messages();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Some(v) = to {
        query.append_pair("return_to", v);
    }
    if let Some(v) = acr {
        query.append_pair("acr", v);
    }
    let link = format!(
        r#"<p><a href="/auth/webauthn?{}">{}</a></p><noscript>{}</noscript>"#,
        escape(&query.finish()),
        escape(m.wa_title),
        escape(m.wa_javascript)
    );
    if offer_password {
        super::super::render_local_login_form(ui, to, acr, token, None).replacen(
            "</form>",
            &format!("</form>{link}"),
            1,
        )
    } else {
        Page::new(
            ui,
            m.wa_title,
            &format!("<h1>{}</h1>{link}", escape(m.wa_title)),
        )
        .render()
    }
}
pub(super) fn failure(state: &AppState, headers: &HeaderMap, e: &Error) -> Response {
    let ui = state.presentation_for(headers, None);
    let m = ui.messages();
    local_auth_response(
        e.status(),
        Page::new(
            ui,
            m.wa_title,
            &format!(
                "<h1>{}</h1><p role=\"alert\">{}</p>",
                escape(m.wa_title),
                escape(match e {
                    Error::Factor(FactorError::RetirementDenied) => m.wa_retirement_denied,
                    Error::Limited => m.local_too_many_attempts,
                    Error::Unavailable | Error::Factor(FactorError::Unavailable) =>
                        m.local_login_unavailable,
                    _ => m.wa_failed,
                })
            ),
        )
        .render(),
    )
}
pub(super) fn done(state: &AppState, headers: &HeaderMap) -> Result<Response> {
    let ui = state.presentation_for(headers, None);
    let m = ui.messages();
    let mut r = local_auth_response(
        StatusCode::OK,
        Page::new(
            ui,
            m.wa_title,
            &format!(
                "<h1>{}</h1><p id=\"updated\">{}</p>",
                escape(m.wa_title),
                escape(m.wa_done)
            ),
        )
        .render(),
    );
    pending::cookie(&mut r, "", 0)?;
    Ok(r)
}
fn frame(ui: Presentation<'_>, body: &str) -> Response {
    let m = ui.messages();
    hosted_page::webauthn(
        ui,
        &format!(
            r#"<h1>{}</h1><noscript>{}</noscript><div id="wa" hidden>{body}</div><p id="failed" role="alert" hidden>{}</p>"#,
            escape(m.wa_title),
            escape(m.wa_javascript),
            escape(m.wa_failed)
        ),
    )
}
fn label(mode: Mode, m: &Messages) -> (&'static str, &'static str) {
    match mode {
        Mode::Passkey => ("passkey", m.wa_passkey),
        Mode::SecurityKey => ("security_key", m.wa_key),
        Mode::Hardware => ("hardware", m.wa_hardware),
        Mode::HardwarePassword => ("hardware_password", m.wa_dual),
    }
}
fn form(p: &Pending, endpoint: &str) -> String {
    format!(
        r#"<form method="post" action="/auth/webauthn/{endpoint}"><input type="hidden" name="csrf_token" value="{}">"#,
        escape(&p.csrf)
    )
}
pub(super) fn entry(site: &Site<'_>, p: &Pending, ui: Presentation<'_>) -> Response {
    let m = ui.messages();
    let mut body = String::new();
    if p.csrf != p.original {
        let _ = write!(body, r#"<p role="alert">{}</p>"#, escape(m.wa_failed));
    }
    let password = format!(
        r#"<label>{}<input name="identifier" autocomplete="username" required></label><label>{}<input type="password" name="password" autocomplete="current-password" required></label>"#,
        escape(m.identifier_label),
        escape(m.password_label)
    );
    for manage in [false, true] {
        if manage && (p.acr.is_some() || p.return_to.is_some()) {
            continue;
        }
        let (title, prefix) = if manage {
            (m.wa_manage, "manage_")
        } else {
            (m.sign_in_heading, "")
        };
        let _ = write!(body, "<h2>{}</h2>", escape(title));
        for mode in MODES {
            if site.acr(mode, p.acr.as_deref()).is_err() {
                continue;
            }
            let (name, caption) = label(mode, m);
            let _ = write!(
                body,
                r#"{}{}<button name="action" value="{prefix}{name}">{}</button></form>"#,
                form(p, "start"),
                if mode.password() { &password } else { "" },
                escape(caption)
            );
        }
        if manage
            && super::super::local_password_session_acr_with_policy(&site.policy, None).is_ok()
        {
            let _ = write!(
                body,
                r#"{}{password}<button name="action" value="manage_first">{}</button></form>"#,
                form(p, "start"),
                escape(m.wa_first)
            );
        }
    }
    frame(ui, &body)
}
pub(super) fn manage(site: &Site<'_>, p: &Pending, ui: Presentation<'_>, ids: &[Uuid]) -> Response {
    let m = ui.messages();
    let mut body = String::new();
    for id in std::iter::once(None).chain(ids.iter().copied().map(Some)) {
        body.push_str(&form(p, "change"));
        if let Some(id) = id {
            let _ = write!(
                body,
                r#"<input type="hidden" name="id" value="{id}"><p>{id}</p><button name="action" value="revoke">{}</button><h2>{}</h2>"#,
                escape(m.wa_revoke),
                escape(m.wa_replace)
            );
        } else {
            let _ = write!(body, "<h2>{}</h2>", escape(m.wa_add));
        }
        for mode in MODES {
            if site.enabled(mode) {
                let (name, caption) = label(mode, m);
                let _ = write!(
                    body,
                    r#"<button name="action" value="{name}">{}</button>"#,
                    escape(caption)
                );
            }
        }
        body.push_str("</form>");
    }
    frame(ui, &body)
}
pub(super) fn ceremony(
    ui: Presentation<'_>,
    p: &Pending,
    opts: &serde_json::Value,
    conditional: bool,
) -> Response {
    let m = ui.messages();
    let select = if conditional {
        format!(
            r#"<label>{}<input id="autofill" autocomplete="username webauthn"></label>"#,
            escape(m.wa_select)
        )
    } else {
        String::new()
    };
    frame(
        ui,
        &format!(
            r#"{select}<button type="button" id="continue" data-options="{}" data-create="{}">{}</button>{}</form>"#,
            escape(&opts.to_string()),
            matches!(p.step, Step::Register { .. }),
            escape(m.wa_continue),
            form(p, "finish")
        ),
    )
}
