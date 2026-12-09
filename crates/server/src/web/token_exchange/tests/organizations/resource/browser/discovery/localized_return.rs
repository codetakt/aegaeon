use super::*;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_organization_picker_and_consent_return_to_the_application() -> TestResult {
    let fixture = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured_discovery(&fixture).await?;
    let result = fixture::in_epoch(&state, Box::pin(check_returns(&fixture, &state))).await;
    fixture::finish(&state).await?;
    fixture.cleanup(result).await
}

async fn check_returns(fixture: &Fixture, state: &AppState) -> TestResult {
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let sid = session(state, format!("organization-user-{}", fixture.users[1])).await?;
    let selector = selector_uri(state, &key)?;
    let registration_name: String = sqlx::query_scalar(
        "SELECT name FROM aegaeon.clients WHERE environment_id=$1 AND client_identifier=$2",
    )
    .bind(state.environment_id)
    .bind(OWNER)
    .fetch_one(&fixture.pool)
    .await?;
    assert!(!registration_name.is_empty() && registration_name != OWNER);
    for (locale, browser, application_label, heading, link) in [
        (
            "en",
            "ja",
            "Application (client ID)",
            "Returning to the application",
            "Return to the application",
        ),
        (
            "ja",
            "en",
            "アプリケーション（クライアント ID）",
            "アプリケーションに戻っています",
            "アプリケーションに戻る",
        ),
    ] {
        let uri = format!("{selector}&ui_locales={locale}");
        for consent in [None, Some("deny"), Some("approve")] {
            let (status, picker) = page_in_language(state, &sid, &uri, None, Some(browser)).await?;
            assert_eq!(status, StatusCode::OK);
            let check_application = |html: &str| {
                assert!(html.contains(&format!(
                    "<dt>{application_label}</dt><dd><strong><bdi>{OWNER}</bdi></strong></dd>"
                )));
                assert_eq!(html.matches(&format!(">{OWNER}<")).count(), 1);
                assert!(
                    !html.contains(&registration_name),
                    "unapproved registration name"
                );
            };
            check_application(&picker);
            let mut form = picker;
            if consent.is_some() {
                let select = [
                    ("transaction", transaction(&form)?),
                    ("decision", "select:0"),
                ];
                let (status, consent_page) =
                    page_in_language(state, &sid, "/auth/consent", Some(&select), Some(browser))
                        .await?;
                assert_eq!(status, StatusCode::OK);
                check_application(&consent_page);
                form = consent_page;
            }
            let decision = [
                ("transaction", transaction(&form)?),
                ("decision", consent.unwrap_or("deny")),
            ];
            let (status, result) =
                page_in_language(state, &sid, "/auth/consent", Some(&decision), Some(browser))
                    .await?;
            assert_eq!(status, StatusCode::OK);
            assert!(result.contains(&format!(r#"<html lang="{locale}">"#)));
            assert!(result.contains(&format!("<title>{heading}</title>")));
            assert!(result.contains(&format!("<h1>{heading}</h1>")));
            assert!(result.contains(&format!(">{link}</a>")));
            // The ordinary fallback link carries the registered callback and original state.
            if consent == Some("approve") {
                code(&result, &state.issuer)?;
            } else {
                assert!(result.contains("error=access_denied"));
                assert!(code(&result, &state.issuer).is_err());
            }
        }
    }
    Ok(())
}
