use super::*;

async fn localized_uri(state: &AppState, sid: &str, source: &str) -> TestResult<String> {
    let plain = format!(
        "{}&ui_locales=fr%20ja-JP",
        authorize_uri(state, Some("login consent"))?
    );
    match source {
        "direct" => Ok(plain),
        "direct-form-post" => Ok(format!("{plain}&response_mode=form_post")),
        "browser" => authorize_uri(state, Some("login consent")),
        "pushed" => {
            let fields: Vec<(String, String)> =
                serde_urlencoded::from_str(plain.split_once('?').ok_or("query")?.1)?;
            let form = fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let (status, body) = send(state, sid, "/par", Some(form), None).await?;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let pushed: Value = serde_json::from_str(&body)?;
            Ok(format!(
                "/authorize?{}",
                serde_urlencoded::to_string([
                    ("client_id", CLIENT),
                    (
                        "request_uri",
                        pushed["request_uri"].as_str().ok_or("pushed URI")?
                    ),
                    ("ui_locales", "en"),
                ])?
            ))
        }
        mode => {
            let signed = request_objects::signed_request(state, mode)?;
            let outer = request_objects::authorization_uri(state, sid, &signed, mode).await?;
            Ok(format!("{outer}&ui_locales=ja"))
        }
    }
}

async fn journey(
    primary: &AppState,
    replica: &AppState,
    uri: &str,
    expected: &str,
    initial_language: &'static str,
    form_post_decision: Option<&str>,
) -> TestResult {
    let lang = format!(r#"<html lang="{expected}">"#);
    let mut browser = Browser {
        language: Some(initial_language),
        ..Browser::default()
    };
    let start = browser.request(primary, uri, None).await?;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    browser.language = Some(if expected == "ja" { "en" } else { "ja" });
    let login = browser
        .request(replica, &start.location.ok_or("sign-in")?, None)
        .await?;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    assert!(login.body.contains(&lang), "login language");
    let continuation = field(&login.body, "return_to")?;
    let csrf = field(&login.body, "csrf_token")?;
    let failed_login = browser
        .request(
            replica,
            "/auth/login",
            Some(vec![
                ("identifier", "consent-user"),
                ("password", "incorrect-password"),
                ("csrf_token", &csrf),
                ("return_to", &continuation),
            ]),
        )
        .await?;
    assert_eq!(failed_login.status, StatusCode::UNAUTHORIZED);
    assert!(failed_login.body.contains(&lang), "retry language");
    let detail = if expected == "ja" {
        "サインインできませんでした。"
    } else {
        "Sign-in failed."
    };
    assert!(failed_login.body.contains(&format!(
        r#"role="alert" data-message-id="local_sign_in_failed">{detail}</div>"#
    )));
    assert_eq!(field(&failed_login.body, "return_to")?, continuation);
    let retry_csrf = field(&failed_login.body, "csrf_token")?;
    assert_ne!(retry_csrf, csrf);
    let signed_in = browser
        .request(
            replica,
            "/auth/login",
            Some(vec![
                ("identifier", "consent-user"),
                ("password", PASSWORD),
                ("csrf_token", &retry_csrf),
                ("return_to", &continuation),
            ]),
        )
        .await?;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
    assert!(
        signed_in.body.contains(&lang),
        "sign-in continuation language"
    );
    let consent = browser
        .request(replica, &continuation_destination(&signed_in.body)?, None)
        .await?;
    assert_eq!(consent.status, StatusCode::OK, "{}", consent.body);
    assert!(consent.body.contains(&lang), "consent language");
    let account_guidance = if expected == "ja" {
        "「アクセスを拒否」を選んでアプリに戻ってください。"
    } else {
        "choose “Deny access” and return to your application."
    };
    assert!(consent.body.contains(account_guidance), "consent guidance");
    let messages = if expected == "ja" {
        crate::web::Locale::Ja.messages()
    } else {
        crate::web::Locale::En.messages()
    };
    assert!(consent.body.contains(messages.permission_openid));
    assert!(consent.body.contains(messages.permission_email));
    let done = browser
        .request(
            replica,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&consent.body)?),
                ("decision", form_post_decision.unwrap_or("deny")),
            ]),
        )
        .await?;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains(&lang), "decision continuation language");
    if let Some(decision) = form_post_decision {
        verify_form_post(&done, &browser, replica, expected, decision).await?;
    } else {
        let heading = if expected == "ja" {
            "アプリケーションに戻っています"
        } else {
            "Returning to the application"
        };
        assert!(done.body.contains(&format!("<h1>{heading}</h1>")));
        assert!(continuation_destination(&done.body)?.contains("access_denied"));
    }
    Ok(())
}

async fn invalid_prompt_form(state: &AppState, locale: &str) -> TestResult {
    let uri = format!(
        "{}&response_mode=form_post&ui_locales={locale}",
        authorize_uri(state, Some("none consent"))?
    );
    let mut browser = Browser {
        language: Some(if locale == "en" { "ja" } else { "en" }),
        ..Browser::default()
    };
    let page = browser.request(state, &uri, None).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(&format!(r#"<html lang="{locale}">"#)));
    assert_eq!(field(&page.body, "error")?, "invalid_request");
    assert_eq!(field(&page.body, "iss")?, state.issuer.as_str());
    assert!(page.location.is_none());
    assert!(browser.cookies.is_empty());
    Ok(())
}

async fn verify_form_post(
    page: &Page,
    browser: &Browser,
    state: &AppState,
    locale: &str,
    decision: &str,
) -> TestResult {
    let (title, button, hint) = if locale == "ja" {
        ("送信しています…", "続行", "JavaScript が無効です。")
    } else {
        ("Submitting…", "Continue", "JavaScript is disabled.")
    };
    assert!(page.body.contains(&format!("<title>{title}</title>")));
    assert!(page.body.contains(hint));
    assert!(page
        .body
        .contains(&format!(r#"<button type="submit">{button}</button>"#)));
    assert!(page
        .body
        .contains(r#"method="post" action="https://client.example.com/callback""#));
    assert!(page.location.is_none());
    assert_eq!(page.cache_control.as_deref(), Some("no-store"));
    assert_eq!(field(&page.body, "iss")?, state.issuer.as_str());
    assert!(!field(&page.body, "state")?.is_empty());
    if decision == "approve" {
        let code = field(&page.body, "code")?;
        let sid = browser
            .cookies
            .get("aegaeon_auth_session")
            .ok_or("sign-in cookie")?;
        let token = redeem(state, sid, &serde_json::json!({"code":code}).to_string()).await?;
        assert!(token["access_token"].is_string());
    } else {
        assert_eq!(field(&page.body, "error")?, "access_denied");
        assert!(!page.body.contains(r#"name="code""#));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and Redis"]
async fn shared_redis_authorization_locale_survives_sign_in_and_consent() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL is required")?;
    for (source, expected, decision) in [
        ("direct", "ja", None),
        ("browser", "ja", None),
        ("pushed", "ja", None),
        ("jar-login-consent-locale-ja", "ja", None),
        ("par-jar-login-consent-locale-ja", "ja", None),
        ("jar-login-consent", "en", None),
        ("par-jar-login-consent", "en", None),
        ("direct-form-post", "ja", Some("approve")),
        ("jar-form-post-login-consent-locale-ja", "ja", Some("deny")),
        (
            "par-form-post-login-consent-locale-ja",
            "ja",
            Some("approve"),
        ),
        ("par-form-post-login-consent", "en", Some("deny")),
    ] {
        let env = setup_test_environment(&pool).await?;
        let result = async {
            let (mut primary, sid) = fixture(&pool, &env).await?;
            update_test_policy(&mut primary, |policy| {
                policy.strict_authorize_redirect = true
            })
            .await?;
            if source == "direct-form-post" {
                for locale in ["en", "ja"] {
                    invalid_prompt_form(&primary, locale).await?;
                }
            }
            user(&pool, &env).await?;
            let mut replica = test_app_state(pool.clone(), &env).await?;
            // Both replicas use the same test issuer signing key, as the token
            // endpoint now redeems the code returned by the localized form.
            replica.keys.access_token = primary.keys.access_token.clone();
            request_objects::shared_protocol_stores(&mut primary).await?;
            request_objects::shared_protocol_stores(&mut replica).await?;
            let uri = localized_uri(&primary, &sid, source).await?;
            journey(
                &primary,
                &replica,
                &uri,
                expected,
                if source == "browser" { "ja" } else { "en" },
                decision,
            )
            .await
        }
        .await;
        finish_test(result, cleanup_test_environment(&pool, &env).await)?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_consent_identifies_the_client_once_and_keeps_the_resource_visible() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let (state, sid) = fixture(&pool, &env).await?;
        for (language, same_client) in [
            ("en", "Same identifier as the application above"),
            ("ja", "上に表示したアプリケーションのクライアント ID と同じ"),
        ] {
            let mut browser = Browser {
                language: Some(language),
                ..Browser::default()
            };
            browser
                .cookies
                .insert("aegaeon_auth_session".into(), sid.clone());
            for (scope, expected) in [
                ("email", same_client.to_owned()),
                (
                    "openid email",
                    crate::resource_audience::userinfo(state.issuer.as_str()),
                ),
            ] {
                let uri = authorize_uri(&state, Some("consent"))?;
                let (_, query) = uri.split_once('?').ok_or("authorization query")?;
                let mut pairs: Vec<(String, String)> = serde_urlencoded::from_str(query)?;
                pairs.retain(|(key, _)| {
                    key != "scope" && (scope.starts_with("openid") || key != "nonce")
                });
                pairs.push(("scope".into(), scope.into()));
                let uri = format!("/authorize?{}", serde_urlencoded::to_string(pairs)?);
                let page = browser.request(&state, &uri, None).await?;
                assert_eq!(page.status, StatusCode::OK, "{}", page.body);
                assert_eq!(
                    page.body.matches(&format!("<bdi>{CLIENT}</bdi>")).count(),
                    1
                );
                assert!(page
                    .body
                    .contains(&format!("<dd><bdi>{expected}</bdi></dd>")));
                transaction(&page.body)?;
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_hosted_password_errors_preserve_status_and_message_id_in_both_languages() -> TestResult
{
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL is required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let state = test_app_state(pool.clone(), &env).await?;
        for (language, detail) in [
            ("ja", "サインイン後の戻り先が正しくありません。サインインを始めたアプリからやり直してください。"),
            ("en", "return_to must be a relative path"),
        ] {
            let mut browser = Browser {
                language: Some(language),
                ..Browser::default()
            };
            for path in ["/auth/login", "/auth/activate", "/auth/password/reset"] {
                let page = browser
                    .request(&state, &format!("{path}?return_to=not-a-path"), None)
                    .await?;
                assert_eq!(page.status, StatusCode::BAD_REQUEST);
                assert!(page.body.contains(&format!(r#"<html lang="{language}">"#)));
                assert!(page.body.contains(&format!(
                    r#"<p data-message-id="local_invalid_return">{detail}</p>"#
                )));
                assert!(page.location.is_none());
                assert!(browser.cookies.is_empty());
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}
