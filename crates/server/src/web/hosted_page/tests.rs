use super::*;
use crate::web::presentation::Presentation;
use axum::body::to_bytes;

#[tokio::test]
async fn public_mail_landing_is_direct_self_contained_and_disables_caching() {
    let response = landing(
        Presentation::DEFAULT,
        "https://example.test",
        Uuid::from_u128(1),
        "opaque-csrf",
        42,
    );
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers();
    assert!(headers.get(header::LOCATION).is_none());
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    let csp = headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'nonce-"));
    assert!(csp.contains("connect-src 'self'"));
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_owned();
    let body = to_bytes(response.into_body(), 65_536).await.unwrap();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(html.contains("data-csrf=\"opaque-csrf\""));
    assert!(html.contains(r#"<meta name="referrer" content="no-referrer">"#));
    assert!(html.contains(r#"<link rel="icon" href="data:," data-empty-icon>"#));
    assert!(csp.ends_with("img-src 'self'"));
    assert!(html.contains(r#"<span class="brand-name">Aegaeon</span>"#));
    assert!(html.contains(&format!("<style nonce=\"{nonce}\">")));
    assert!(csp.contains(&format!("style-src 'nonce-{nonce}'")));
    assert!(!html.contains("<script src="));
}

#[tokio::test]
async fn branded_unavailable_landing_clears_the_fragment_before_image_markup() {
    let light = "a".repeat(64);
    let dark = "b".repeat(64);
    let assets = serde_json::from_value(serde_json::json!({
        "lightLogo": light, "darkLogo": dark, "favicon": light,
    }))
    .unwrap();
    let settings = crate::web::PresentationSettings::new(Some("Example service"), None)
        .unwrap()
        .with_assets(Some(&assets));
    let response = landing(
        settings.for_request(None, None),
        "https://issuer.example.test",
        Uuid::from_u128(1),
        "fixture",
        42,
    );
    let live = to_bytes(response.into_body(), 65_536).await.unwrap();
    let html = std::str::from_utf8(&live).unwrap();
    let capture = html.find("let mail = entry.hash").unwrap();
    let clear = html.find("history.replaceState").unwrap();
    let release = html.find("node.replaceWith(node.content)").unwrap();
    assert!(capture < clear && clear < release);
    assert!(html.contains("<template data-brand-asset><link"));
    assert!(html.contains("<template data-brand-asset><picture "));
    assert!(release < html.find("<template data-brand-asset>").unwrap());
    let response = unavailable(settings.for_request(None, None));
    let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(policy.contains("connect-src 'none'") && policy.contains("img-src 'self'"));
    let body = to_bytes(response.into_body(), 65_536).await.unwrap();
    let html = std::str::from_utf8(&body).unwrap();
    let clear = html.find("clearFragment();").unwrap();
    for tag in ["<link", "<style", "<source", "<img"] {
        assert!(clear < html.find(tag).unwrap());
    }
    assert!(html.contains(&format!("/assets/branding/{light}.png")));
    assert!(html.contains(&format!("/assets/branding/{dark}.png")));
    assert!(html.contains("Example service") && !html.contains("<form"));
}

#[tokio::test]
#[ignore = "requires Node, OpenSSL and AEGAEON_CHROMIUM"]
async fn hosted_browser_walkthrough() {
    for locale in crate::web::Locale::SUPPORTED {
        browser_journey(locale).await;
    }
}

async fn browser_journey(locale: crate::web::Locale) {
    let issuer = "https://issuer.example.test";
    let environment = Uuid::from_u128(1);
    let name = "W".repeat(64);
    let colors = serde_json::from_value(crate::web::presentation::fixture_palette()).unwrap();
    let landing_links = serde_json::from_value(serde_json::json!({
        "terms": "https://issuer.example.test/legal/terms",
        "privacy": "https://issuer.example.test/legal/privacy",
        "support": "https://mail.example.org/support",
        "home": "https://mail.example.org/service",
    }))
    .unwrap();
    let settings = crate::web::PresentationSettings::new(Some(&name), None)
        .unwrap()
        .with_theme(Some(&colors), crate::web::HeadingTypeface::Serif, None)
        .unwrap()
        .with_footer(Some(&landing_links), false)
        .unwrap();
    let response = landing(
        settings.for_request(Some(locale.tag()), None),
        issuer,
        environment,
        "synthetic-landing-csrf",
        1_800_000_000,
    );
    let mut page = browser_page(response).await;
    page["locale"] = locale.tag().into();
    let reviewed_settings = reviewed_account_settings();
    let reviewed = reviewed_settings.for_request(Some(locale.tag()), None);
    page["accountPages"] = reviewed_account_pages(reviewed).await;
    page["reviewedLanding"] = browser_page(landing(
        reviewed,
        issuer,
        environment,
        "synthetic-landing-csrf",
        1_800_000_000,
    ))
    .await;
    let mut login_response = ().into_response();
    crate::util::apply_auth_html_security_headers(&mut login_response);
    let login_headers: std::collections::BTreeMap<_, _> = login_response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect();
    let mut login_pages = std::collections::BTreeMap::new();
    for locale in ["en", "ja"] {
        for face in ["sans", "serif"] {
            let doc = serde_json::from_value(serde_json::json!({
                "serviceName":"学園", "defaultLocale":"en", "headingTypeface":face,
                "hideProviderAttribution": face == "serif",
                "colors":crate::web::presentation::fixture_palette(),
            }))
            .unwrap();
            let settings =
                crate::runtime_configuration::PresentationDocument::settings(Some(&doc)).unwrap();
            let login = crate::web::form_helpers::render_local_login_form(
                settings.for_request(Some(locale), None),
                None,
                None,
                "csrf",
                Some(crate::web::presentation::LocalMessage::InvalidSignInSubmission),
            );
            login_pages.insert(format!("/theme/{locale}/{face}"), login);
        }
    }
    let same_color_theme = |color: &str| {
        serde_json::json!({
            "primary":color, "primaryHover":color, "onPrimary":color, "page":color,
            "surface":color, "bodyText":color, "border":color, "link":color, "focus":color,
        })
    };
    let palette: crate::web::BrandColors = serde_json::from_value(serde_json::json!({
        "light":same_color_theme("#f5f5f5"), "dark":same_color_theme("#222222"),
    }))
    .unwrap();
    let review = palette
        .review()
        .expect("same-color palette requires acknowledgment");
    let reviewed = crate::web::PresentationSettings::default()
        .with_theme(
            Some(&palette),
            crate::web::HeadingTypeface::Sans,
            Some(&review.fingerprint),
        )
        .unwrap();
    for locale in ["en", "ja"] {
        let login = crate::web::form_helpers::render_local_login_form(
            reviewed.for_request(Some(locale), None),
            None,
            None,
            "csrf",
            None,
        );
        login_pages.insert(format!("/reviewed-login/{locale}"), login);
    }
    page["loginPages"] = serde_json::json!(login_pages);
    page["loginHeaders"] = serde_json::json!(login_headers);
    let links = serde_json::from_value(serde_json::json!({
        "privacy": "https://issuer.example.test/legal/privacy?edition=1&lang=all",
        "home": "https://mail.example.org/service"
    }))
    .unwrap();
    let branded = settings.with_footer(Some(&links), true).unwrap();
    for locale in ["en", "ja"] {
        let form = crate::web::logout_confirmation::confirmation_for_browser_test(
            branded.for_request(Some(locale), None),
        );
        page["confirmations"][locale] = browser_page(form).await;
    }
    let callback = "https://mail.example.org/callback";
    let state = Some("opaque & state");
    page["formPost"] = serde_json::json!({
        "success": browser_page(crate::form_post::authorization_success_localized(
            callback, "example+code", state, issuer, locale
        ).unwrap()).await,
        "denial": browser_page(crate::form_post::authorization_error_localized(
            callback, "access_denied", Some("consent denied"), state, issuer, locale
        ).unwrap()).await
    });
    page["pickerPages"] = picker_browser_pages(locale).await;
    tokio::task::spawn_blocking(move || run_browser(page))
        .await
        .unwrap();
}

async fn picker_browser_pages(locale: crate::web::Locale) -> serde_json::Value {
    use crate::web::{BrandColors, HeadingTypeface, PresentationSettings};

    let tag = locale.tag();
    let choices = [
        ("North Campus", "org_north_campus"),
        ("South Campus", "org_south_campus"),
    ];
    let mut legacy_raw = crate::web::presentation::fixture_palette();
    legacy_raw["light"]["primary"] = "#76B4C4".into();

    let mut outlined_raw = crate::web::presentation::fixture_palette();
    outlined_raw["light"]["primary"] = "#76B4C4".into();
    outlined_raw["light"]["pickerStyle"] = "outlined".into();
    outlined_raw["dark"]["pickerStyle"] = "outlined".into();

    let mut filled_raw = crate::web::presentation::fixture_palette();
    filled_raw["light"]["pickerStyle"] = "filled".into();
    filled_raw["light"]["pickerBackground"] = "#184e59".into();
    filled_raw["light"]["pickerHoverBackground"] = "#103942".into();
    filled_raw["light"]["pickerText"] = "#ffffff".into();
    filled_raw["dark"]["pickerStyle"] = "filled".into();
    filled_raw["dark"]["pickerBackground"] = "#8fd3df".into();
    filled_raw["dark"]["pickerHoverBackground"] = "#b0e3ec".into();
    filled_raw["dark"]["pickerText"] = "#0d2024".into();

    let mut mixed_raw = crate::web::presentation::fixture_palette();
    mixed_raw["light"]["pickerBackground"] = "#f2f7f8".into();
    mixed_raw["light"]["pickerHoverBackground"] = "#dfecef".into();
    mixed_raw["light"]["pickerText"] = "#132b30".into();
    mixed_raw["light"]["pickerBorder"] = "#245963".into();

    let mut pages = serde_json::Map::new();
    for (slug, raw, interaction) in [
        (
            "legacy",
            legacy_raw,
            if tag == "en" {
                Some("pointer")
            } else {
                Some("keyboard")
            },
        ),
        ("outlined", outlined_raw, Some("pointer")),
        ("filled", filled_raw, Some("keyboard")),
        ("mixed", mixed_raw, None),
    ] {
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        let accepted = palette.review().map(|review| review.fingerprint);
        let settings = PresentationSettings::new(Some("Example service"), Some(tag))
            .unwrap()
            .with_theme(Some(&palette), HeadingTypeface::Sans, accepted.as_deref())
            .unwrap();
        let token = format!("picker-tx-{tag}-{slug}");
        let response = crate::web::authorize_endpoint::render_picker_response(
            settings.for_request(Some(tag), None),
            "Example client",
            &token,
            choices,
            true,
        );
        let mut entry = browser_page(response).await;
        entry["locale"] = tag.into();
        entry["token"] = token.into();
        entry["expected"] = palette.picker_preview_json();
        entry["interaction"] = interaction.into();
        pages.insert(format!("/picker/{tag}/{slug}"), entry);
    }
    pages.into()
}

fn reviewed_account_settings() -> crate::web::PresentationSettings {
    use crate::web::{BrandColors, HeadingTypeface, PresentationSettings};

    let theme = |color: &str| {
        serde_json::json!({
            "primary":color, "primaryHover":color, "onPrimary":color, "page":color,
            "surface":color, "bodyText":color, "border":color, "link":color, "focus":color,
        })
    };
    let colors: BrandColors = serde_json::from_value(serde_json::json!({
        "light":theme("#f5f5f5"), "dark":theme("#222222"),
    }))
    .unwrap();
    let review = colors.review().unwrap();
    PresentationSettings::default()
        .with_theme(
            Some(&colors),
            HeadingTypeface::Sans,
            Some(&review.fingerprint),
        )
        .unwrap()
}

async fn reviewed_account_pages(presentation: Presentation<'_>) -> serde_json::Value {
    use crate::web::form_helpers::{render_local_password_form, LocalPasswordForm};
    let messages = presentation.messages();
    let mut pages = serde_json::Map::new();
    for (action, title) in [
        ("/auth/activate", messages.activate_account),
        ("/auth/password/reset", messages.reset_password),
    ] {
        let page = render_local_password_form(LocalPasswordForm {
            presentation,
            title,
            heading: title,
            action,
            submit_label: title,
            token: None,
            return_to: None,
            csrf_token: "fixture",
            error: None,
        });
        pages.insert(action.into(), page.into());
    }
    let disclosure =
        crate::web::authorize_endpoint::offline_disclosure(presentation.locale, 86_400, false);
    let page =
        crate::web::presentation::Page::new(presentation, messages.consent_heading, &disclosure);
    pages.insert("/auth/consent".into(), page.render_decision().into());
    let account_pages = crate::web::saved_permissions::tests::reviewed_pages(presentation);
    let contact_pages = crate::web::contact_verification::tests::reviewed_pages(presentation);
    for (path, response) in account_pages.into_iter().chain(contact_pages) {
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let html = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
        pages.insert(path, std::str::from_utf8(&html).unwrap().into());
    }
    pages.into()
}

pub(in crate::web) fn run_browser(page: serde_json::Value) {
    use std::{
        io::Write,
        path::Path,
        process::{Command, Stdio},
    };
    let script = std::env::var_os("AEGAEON_HOSTED_BROWSER_TEST_SCRIPT").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/organizations/hosted_invitation_browser.mjs")
        },
        std::path::PathBuf::from,
    );
    let mut node = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .spawn()
        .expect("Node for browser test");
    node.stdin
        .take()
        .unwrap()
        .write_all(page.to_string().as_bytes())
        .unwrap();
    assert!(node.wait().unwrap().success());
}

async fn browser_page(response: axum::response::Response) -> serde_json::Value {
    let headers: std::collections::BTreeMap<_, _> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
        .collect();
    let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
    serde_json::json!({"headers":headers,"html":std::str::from_utf8(&bytes).unwrap()})
}
