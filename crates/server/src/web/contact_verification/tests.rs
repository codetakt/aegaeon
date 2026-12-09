use super::*;
use crate::web::test_support::TestResult;
use axum::http::{header, HeaderValue};

mod postgres;

pub(in crate::web) fn reviewed_pages(presentation: Presentation<'_>) -> Vec<(String, Response)> {
    let operation = Uuid::from_u128(43);
    let token = "A".repeat(43);
    [Action::Begin, Action::Verify, Action::Status]
        .into_iter()
        .map(|action| {
            let response = rendering::form(presentation, action, Some(operation), &token)
                .map_err(|err| err.status())
                .expect("valid contact form fixture");
            (action.path().to_owned(), response)
        })
        .collect()
}

#[test]
fn contact_input_rejects_duplicate_cookies_and_secret_queries() -> TestResult {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("unrelated=ok; session=first; session=second"),
    );
    assert!(input::cookie(&headers, "session").is_err());
    headers.insert(header::COOKIE, HeaderValue::from_static("session=first"));
    headers.append(header::COOKIE, HeaderValue::from_static("session=second"));
    assert!(input::cookie(&headers, "session").is_err());
    for query in ["proof=secret", "operation=nil", "operation=00000000-0000-0000-0000-000000000000", "operation=87C30418-2C83-4EBA-B204-C285DD68E163", "operation=87c30418-2c83-4eba-b204-c285dd68e163&operation=87c30418-2c83-4eba-b204-c285dd68e163"] {
        let uri:Uri=format!("/auth/contact/verify?{query}").parse()?;
        assert!(input::query_operation(&uri,Action::Verify).is_err());
    }
    let uri: Uri = "/auth/contact/verify?operation=87c30418-2c83-4eba-b204-c285dd68e163".parse()?;
    assert!(input::query_operation(&uri, Action::Verify).is_ok());
    assert!(input::query_operation(&uri, Action::Begin).is_err());
    Ok(())
}

#[tokio::test]
async fn contact_form_has_private_security_headers_and_no_script() -> TestResult {
    let response = rendering::form(
        Presentation::DEFAULT,
        Action::Begin,
        Some(Uuid::new_v4()),
        &"a".repeat(43),
    )
    .map_err(|_| "form")?;
    assert_eq!(response.headers()[header::REFERRER_POLICY], "same-origin");
    let cookie = response.headers()[header::SET_COOKIE].to_str()?;
    for attribute in [
        "__Host-aegaeon-contact-begin=",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=300",
    ] {
        assert!(cookie.contains(attribute));
    }
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let csp = response.headers()[header::CONTENT_SECURITY_POLICY].to_str()?;
    assert!(csp.contains("form-action 'self'") && csp.contains("script-src 'none'"));
    let html = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await?
            .to_vec(),
    )?;
    assert!(!html.contains("<script"));
    assert!(html.contains("type=\"password\""));
    assert!(rendering::form(Presentation::DEFAULT, Action::Begin, None, &"\"".repeat(43)).is_err());
    Ok(())
}

#[tokio::test]
async fn contact_forms_and_results_use_the_selected_language_and_service() -> TestResult {
    for (locale, heading, password, message) in [
        (
            crate::web::Locale::En,
            "Confirm your contact address",
            "Current password",
            "could not be validated",
        ),
        (
            crate::web::Locale::Ja,
            "確認コードを入力",
            "現在のパスワード",
            "リクエストを検証できませんでした",
        ),
    ] {
        let settings = crate::web::presentation::PresentationSettings::new(
            Some("Sample <School>"),
            Some(locale.tag()),
        )?;
        let digest = "a".repeat(64);
        let assets =
            serde_json::from_value(serde_json::json!({"lightLogo":digest, "favicon":digest}))?;
        let presentation = Presentation {
            assets: Some(&assets),
            ..settings.for_request(None, None)
        };
        let form = rendering::form(presentation, Action::Verify, None, &"a".repeat(43))
            .map_err(|_| "form")?;
        let result = invalid().render(presentation);
        for (response, expected) in [(form, heading), (result, message)] {
            assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()?
                .contains("img-src 'none'"));
            let body = String::from_utf8(
                axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await?
                    .to_vec(),
            )?;
            assert!(!body.contains("/assets/branding/"));
            assert!(body.contains(&format!(r#"<html lang="{}">"#, locale.tag())));
            assert!(body.contains("Sample &lt;School&gt;") && body.contains(expected));
            if expected == heading {
                assert!(
                    body.contains(password) && body.contains(r#"action="/auth/contact/verify""#)
                );
            }
        }
    }
    Ok(())
}
