use crate::web::{
    authorize_context::AuthorizeRequestContext,
    local_auth_support::local_auth_response,
    presentation::{fill, text, Page, Presentation},
};
use axum::{
    http::{header::REFERRER_POLICY, HeaderValue, StatusCode},
    response::Response,
};

pub(super) use crate::web::presentation::escape;

mod permissions;

pub(super) fn form(
    presentation: Presentation<'_>,
    ctx: &AuthorizeRequestContext,
    transaction: &str,
    issuer: &str,
    organization: Option<&crate::organizations::consent::CapturedConsent>,
    hosted: Option<(&str, &str, i64)>,
) -> Response {
    let messages = presentation.messages();
    let scope = ctx.req.scope.as_deref().unwrap_or("");
    let userinfo = crate::resource_audience::userinfo(issuer);
    let oidc = scope.split(' ').any(|key| key == "openid");
    let default_target = if oidc {
        userinfo.as_str()
    } else {
        &ctx.req.client_id
    };
    let target = ctx.req.resource.as_deref().unwrap_or(default_target);
    let scope_list = permissions::list(
        messages,
        scope,
        oidc && target == userinfo,
        hosted.is_some(),
    );
    let account = hosted.map_or_else(|| format!("<p>{}</p>", messages.browser_account_notice(messages.deny_access)), |(account, subject, seconds)| {
        let notice = fill(
            messages.invitation_access_notice,
            &[
                (
                    "endpoint",
                    &format!("<bdi>{}</bdi>", escape(&format!("{issuer}/organization-invitations"))),
                ),
                ("permission", "<code>organization.invitation.accept</code>"),
                ("seconds", &seconds.max(0).to_string()),
            ],
        );
        format!(
            "<section><h2>{}</h2><dl><dt>{}</dt><dd><bdi>{}</bdi></dd></dl><details><summary>{}</summary><dl><dt>{}</dt><dd><bdi>{}</bdi></dd></dl></details><p>{notice}</p></section>",
            text(messages.invitation_access_heading),
            text(messages.signed_in_account_label),
            escape(presentation.locale.invitation_account_label(account, subject)),
            text(presentation.locale.invitation_messages().technical_details),
            text(messages.account_subject_label),
            escape(subject),
        )
    });
    let organizations = organization.map_or_else(String::new, |captured| {
        organization_disclosure(messages, captured)
    });
    let offline = ctx
        .offline_terms
        .as_ref()
        .map_or_else(String::new, |terms| {
            offline_disclosure(
                presentation.locale,
                terms.lifetime_seconds,
                ctx.offline_capacity_reached,
            )
        });
    let main = format!(
        r#"<h1>{heading}</h1>
<dl><dt>{application}</dt><dd><strong><bdi>{client}</bdi></strong></dd><dt>{resource}</dt><dd><bdi>{target}</bdi></dd><dt>{permissions}</dt><dd>{scope_list}</dd></dl>
{organizations}{account}
<form method="post" action="/auth/consent">
<input type="hidden" name="transaction" value="{transaction}">
{offline}<div class="actions"><button type="submit" name="decision" value="approve">{allow}</button>
<button type="submit" name="decision" value="deny" class="secondary">{deny}</button></div>
</form>"#,
        heading = text(messages.consent_heading),
        application = text(messages.application_label),
        resource = text(messages.resource_label),
        permissions = text(messages.permissions_label),
        allow = text(messages.allow_access),
        deny = text(messages.deny_access),
        client = escape(&ctx.req.client_id),
        target = if target == ctx.req.client_id {
            text(messages.resource_same_client_id)
        } else {
            escape(target)
        },
        transaction = escape(transaction)
    );
    let mut response = local_auth_response(
        StatusCode::OK,
        Page::branded(presentation, messages.consent_heading, &main).render_decision(),
    );
    // Chromium otherwise sends Origin: null for this same-origin form POST.
    // Keep cross-origin referrers suppressed and the exact issuer Origin gate.
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    response
}

pub(in crate::web) fn offline_disclosure(
    locale: crate::web::presentation::Locale,
    seconds: i32,
    full: bool,
) -> String {
    use crate::web::presentation::Locale;
    let (explanation, limit) = match locale {
        Locale::En => (
            "This application can continue to use these permissions after you sign out.",
            "Your saved permissions are full. You can allow this request once or decline it.",
        ),
        Locale::Ja => (
            "許可すると、サインアウトした後も、このアプリはここに表示された権限を使えます。",
            "保存できる許可の件数が上限に達しました。今回だけ許可するか、拒否してください。",
        ),
    };
    if full {
        return format!("<p>{explanation}</p><p role=\"status\">{limit}</p>");
    }
    let (size, unit, japanese) = [
        (86400, "day", "日間"),
        (3600, "hour", "時間"),
        (60, "minute", "分間"),
        (1, "second", "秒間"),
    ]
    .into_iter()
    .find(|(n, _, _)| seconds % n == 0)
    .unwrap_or((1, "second", "秒間"));
    let count = seconds / size;
    let label = match locale {
        Locale::En => format!(
            "Remember this approval for {count} {unit}{}",
            if count == 1 { "" } else { "s" }
        ),
        Locale::Ja => format!("この許可を{count}{japanese}保存する"),
    };
    format!("<p>{explanation}</p><label><input type=\"checkbox\" name=\"remember\" value=\"yes\"> {label}</label>")
}

fn organization_disclosure(
    messages: &crate::web::presentation::Messages,
    captured: &crate::organizations::consent::CapturedConsent,
) -> String {
    let consent = &captured.approval;
    let mut html = format!(
        "<section><h2>{}</h2><dl><dt>{}</dt><dd><bdi>{}</bdi></dd></dl><ul>",
        text(messages.organization_access_heading),
        text(messages.resource_label),
        escape(&consent.request.locations[0])
    );
    for selected in &consent.request.organizations {
        if selected.administrative_access {
            html.push_str(&format!(
                "<li>{}</li>",
                text(messages.administrative_access_notice)
            ));
        }
        let name = captured
            .organization_names
            .get(&selected.identifier)
            .map_or(messages.organization_name_unavailable, String::as_str);
        html.push_str(&format!(
            "<li><strong><bdi>{}</bdi></strong><br>{} <bdi>{}</bdi>{}</li>",
            escape(name),
            text(messages.organization_id_label),
            escape(&selected.identifier),
            permissions::organization(
                messages,
                &selected.privileges,
                captured.issuer_management_target
            )
        ));
    }
    html.push_str(&format!(
        "</ul><p>{}</p></section>",
        text(messages.organization_scope_notice)
    ));
    html
}
