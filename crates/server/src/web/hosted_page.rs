//! Same-origin invitation mail landing and browser UI.
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use super::presentation::{escape as attribute, text, Page, Presentation};

mod fragment;
pub(super) use fragment::{parse_fragment, MailLink};

const SCRIPT: &str = include_str!("hosted_page/landing.js");
const SCREENS: &str = include_str!("hosted_page/screens.js");
const SHOW_ASSETS: &str = r#"for (const node of document.querySelectorAll("template[data-brand-asset]")) {
    const icon = node.content.querySelector('link[rel="icon"]');
    node.replaceWith(node.content);
    if (icon) document.querySelector("link[data-empty-icon]")?.remove();
}"#;

pub(super) fn landing(
    presentation: Presentation<'_>,
    issuer: &str,
    environment_id: Uuid,
    csrf: &str,
    now: i64,
) -> Response {
    let nonce = aegaeon_crypto::rand::random_base64url(24);
    let csp = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self'"
    );
    let catalogs = super::Locale::SUPPORTED.map(|locale| {
        let shell = locale.messages();
        serde_json::json!({
            "tag": locale.tag(), "heading": shell.invitation_heading, "attribution": shell.attribution,
            "footer": {
                "navigation": shell.footer_navigation, "terms": shell.footer_terms,
                "privacy": shell.footer_privacy, "support": shell.footer_support, "home": shell.footer_home,
            },
            "messages": locale.invitation_messages(),
        })
    });
    let script = format!(
        r#"<script nonce="{nonce}" data-issuer="{}" data-environment="{environment_id}" data-csrf="{}" data-now="{now}" data-catalogs="{}">(() => {{ "use strict";
// Remove even malformed fragments before inspecting input or initiating I/O.
// A redirect with a fragment can otherwise forward it to the next origin.
const entry = new URL(location.href);
let mail = entry.hash;
entry.hash = "";
history.replaceState(null, "", entry.pathname + entry.search);
const configuration = document.currentScript.dataset;
const landingStarted = performance.now();
const capturePendingFragment = () => {{
    if (!location.hash) return;
    mail = location.hash;
    history.replaceState(null, "", location.pathname + location.search);
}};
window.addEventListener("hashchange", capturePendingFragment);
document.addEventListener("DOMContentLoaded", () => {{
    window.removeEventListener("hashchange", capturePendingFragment);
    capturePendingFragment();
    {SHOW_ASSETS}
{SCRIPT}
const passwordMinBytes = {minimum};
const passwordMaxBytes = {maximum};
{SCREENS}
start();
}}, {{once: true}});
}})();</script>"#,
        attribute(issuer),
        attribute(csrf),
        attribute(&serde_json::json!(catalogs).to_string()),
        minimum = crate::local_credentials::MIN_PASSWORD_BYTES,
        maximum = crate::local_credentials::MAX_PASSWORD_BYTES,
    );
    let messages = presentation.messages();
    let main = format!(
        r#"<h1>{}</h1><div id="view" aria-live="polite"><p>{}</p></div><noscript>{}</noscript>"#,
        text(messages.invitation_heading),
        text(messages.opening_invitation),
        text(messages.enable_javascript),
    );
    let html = Page {
        style_nonce: Some(&nonce),
        before_assets: &script,
        referrer: Some("no-referrer"),
        ..Page::branded(presentation, messages.invitation_heading, &main)
    }
    .render_decision();
    html_response(html, &csp)
}

/// A mail link can reach a replica whose authority or stores are unavailable.
/// Strip the fragment without reading it, issuing a handle or contacting any service.
pub(super) fn unavailable(mut presentation: Presentation<'_>) -> Response {
    // The unavailable landing only clears the fragment and explains how to retry.
    presentation.links = None;
    let invitation = presentation.locale.invitation_messages();
    let nonce = aegaeon_crypto::rand::random_base64url(24);
    let csp = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self'"
    );
    let clear_fragment = format!(
        r#"<script nonce="{nonce}">
const clearFragment = () => history.replaceState(null, "", location.pathname + location.search);
clearFragment();
window.addEventListener("hashchange", clearFragment);
document.addEventListener("DOMContentLoaded", () => {{
    {SHOW_ASSETS}
}}, {{once: true}});
</script>"#
    );
    let main = format!(
        "<h1>{}</h1><p>{}</p><noscript>{}</noscript>",
        text(invitation.unavailable_heading),
        text(invitation.retry_from_email),
        text(presentation.messages().enable_javascript),
    );
    let html = Page {
        style_nonce: Some(&nonce),
        before_assets: &clear_fragment,
        referrer: Some("no-referrer"),
        ..Page::branded(presentation, invitation.unavailable_heading, &main)
    }
    .render();
    html_response(html, &csp)
}

/// WebAuthn code is static. Browser options are escaped attributes in the
/// body. No user string enters the nonce-bearing executable script.
pub(super) fn webauthn(presentation: Presentation<'_>, main: &str) -> Response {
    let nonce = aegaeon_crypto::rand::random_base64url(24);
    let csp=format!("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self'");
    let script = format!(
        r#"<script nonce="{nonce}">{}</script>"#,
        include_str!("local_webauthn/ceremony.js")
    );
    let html = Page {
        style_nonce: Some(&nonce),
        before_assets: &script,
        // Keep Origin on same-origin POSTs, including native HTML forms.
        referrer: Some("same-origin"),
        ..Page::branded(presentation, presentation.messages().wa_title, main)
    }
    .render();
    let mut response = html_response(html, &csp);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}

fn html_response(html: String, csp: &str) -> Response {
    let Ok(csp) = HeaderValue::from_str(csp) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = (StatusCode::OK, html).into_response();
    crate::util::apply_auth_html_security_headers(&mut response);
    response
        .headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, csp);
    response
}

#[cfg(test)]
pub(super) mod tests;
