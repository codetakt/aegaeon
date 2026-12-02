use super::*;

async fn localized_uri(state: &AppState, sid: &str, source: &str) -> TestResult<String> {
    let plain = format!(
        "{}&ui_locales=fr%20ja-JP",
        authorize_uri(state, Some("login consent"))?
    );
    match source {
        "direct" => Ok(plain),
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
    let signed_in = browser
        .request(
            replica,
            "/auth/login",
            Some(vec![
                ("identifier", "consent-user"),
                ("password", PASSWORD),
                ("csrf_token", &csrf),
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
    let done = browser
        .request(
            replica,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&consent.body)?),
                ("decision", "deny"),
            ]),
        )
        .await?;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body.contains(&lang), "decision continuation language");
    assert!(continuation_destination(&done.body)?.contains("access_denied"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and Redis"]
async fn shared_redis_authorization_locale_survives_sign_in_and_consent() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL is required")?;
    for (source, expected) in [
        ("direct", "ja"),
        ("browser", "ja"),
        ("pushed", "ja"),
        ("jar-login-consent-locale-ja", "ja"),
        ("par-jar-login-consent-locale-ja", "ja"),
        ("jar-login-consent", "en"),
        ("par-jar-login-consent", "en"),
    ] {
        let env = setup_test_environment(&pool).await?;
        let result = async {
            let (mut primary, sid) = fixture(&pool, &env).await?;
            update_test_policy(&mut primary, |policy| {
                policy.strict_authorize_redirect = true
            })
            .await?;
            user(&pool, &env).await?;
            let mut replica = test_app_state(pool.clone(), &env).await?;
            request_objects::shared_protocol_stores(&mut primary).await?;
            request_objects::shared_protocol_stores(&mut replica).await?;
            let uri = localized_uri(&primary, &sid, source).await?;
            journey(
                &primary,
                &replica,
                &uri,
                expected,
                if source == "browser" { "ja" } else { "en" },
            )
            .await
        }
        .await;
        finish_test(result, cleanup_test_environment(&pool, &env).await)?;
    }
    Ok(())
}
