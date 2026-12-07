use super::fixture::*;
use crate::web::test_support::TestResult;
use axum::http::{header, Method, StatusCode};

pub(super) async fn sessions(f: &Fixture) -> TestResult {
    let a = f.session("current<user>", None).await?;
    let b = f.session("current<user>", None).await?;
    let foreign = f.session("foreign-secret-subject", None).await?;
    let hint = f.hint("foreign-secret-subject", Some(&foreign.oidc))?;
    // Cross-site POST has no normal auth cookie; the returning top-level GET does.
    let tx = f
        .start(
            Method::POST,
            &[
                ("id_token_hint", &hint),
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "round trip +&"),
            ],
            None,
        )
        .await?;
    for s in [&a, &b, &foreign] {
        f.intact(s).await?;
    }
    let page = tx.show(&f.state, Some(&a.id)).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("account signed in to this browser"));
    assert!(!page.body.contains("current&lt;user&gt;"));
    assert!(page.body.contains(&format!(
        "Application you will return to (client ID)</dt><dd><bdi>{CLIENT}</bdi>"
    )));
    assert!(!page.body.contains("foreign-secret-subject"));
    assert!(!page.body.contains(&hint));
    assert_eq!(page.headers[header::REFERRER_POLICY], "same-origin");
    assert_eq!(page.headers[header::X_FRAME_OPTIONS], "DENY");
    assert!(page.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()?
        .contains("frame-ancestors 'none'"));
    assert_eq!(tx.show(&f.state, Some(&a.id)).await?.status, StatusCode::OK);
    for s in [&a, &b, &foreign] {
        f.intact(s).await?;
    }
    let done = tx.choose(&f.state, Some(&a.id), "confirm").await?;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    let redirect = url::Url::parse(done.headers[header::LOCATION].to_str()?)?;
    assert_eq!(
        redirect.origin().ascii_serialization(),
        "https://rp.example"
    );
    assert!(redirect
        .query_pairs()
        .any(|(k, v)| k == "state" && v == "round trip +&"));
    assert_eq!(done.headers.get_all(header::SET_COOKIE).iter().count(), 2);
    f.ended(&a).await?;
    f.intact(&b).await?;
    f.intact(&foreign).await?;
    assert_eq!(
        tx.choose(&f.state, Some(&a.id), "confirm").await?.status,
        StatusCode::BAD_REQUEST
    );

    // GET and client_id-only requests use the same confirmation path.
    let tx = f
        .start(
            Method::GET,
            &[
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
            ],
            Some(&b.id),
        )
        .await?;
    f.intact(&b).await?;
    assert_eq!(tx.show(&f.state, Some(&b.id)).await?.status, StatusCode::OK);
    let cancelled = tx.choose(&f.state, Some(&b.id), "cancel").await?;
    assert_eq!(cancelled.status, StatusCode::OK);
    assert!(cancelled.body.contains("cancelled"));
    assert!(!cancelled.headers.contains_key(header::LOCATION));
    f.intact(&b).await?;
    let matching = f.hint("current<user>", Some(&b.oidc))?;
    let tx = f
        .start(
            Method::GET,
            &[("client_id", CLIENT), ("id_token_hint", &matching)],
            Some(&b.id),
        )
        .await?;
    tx.show(&f.state, Some(&b.id)).await?;
    assert_eq!(
        tx.choose(&f.state, Some(&b.id), "confirm").await?.status,
        StatusCode::OK
    );
    f.ended(&b).await?;

    // No current browser session is explicitly bound to no session. A hint
    // without sid cannot revive the old user-wide logout fallback.
    let no_sid_hint = f.hint("foreign-secret-subject", None)?;
    let tx = f
        .start(Method::GET, &[("id_token_hint", &no_sid_hint)], None)
        .await?;
    assert_eq!(tx.show(&f.state, None).await?.status, StatusCode::OK);
    assert_eq!(
        tx.choose(&f.state, None, "confirm").await?.status,
        StatusCode::OK
    );
    f.intact(&foreign).await?;
    let tx = f.start(Method::GET, &[], Some(&foreign.id)).await?;
    tx.show(&f.state, Some(&foreign.id)).await?;
    assert_eq!(
        tx.choose(&f.state, Some(&foreign.id), "confirm")
            .await?
            .status,
        StatusCode::OK
    );
    f.ended(&foreign).await?;
    registered_unicode_return(f).await
}

async fn registered_unicode_return(f: &Fixture) -> TestResult {
    let session = f.session("return-user", None).await?;
    let tx = f
        .start(
            Method::GET,
            &[
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", UNICODE_REDIRECT),
                ("state", "return +"),
            ],
            Some(&session.id),
        )
        .await?;
    assert_eq!(
        tx.show(&f.state, Some(&session.id)).await?.status,
        StatusCode::OK
    );
    let mut request = tx.choice_request(&f.state, Some(&session.id), "confirm")?;
    request
        .headers_mut()
        .insert(header::ACCEPT, "text/html".parse()?);
    let done = send_request(&f.state, request).await?;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let destination = crate::util::append_state(UNICODE_REDIRECT, Some("return +"));
    assert!(done
        .body
        .contains(&format!("href=\"{}\"", destination.replace('&', "&amp;"))));
    assert!(!done.headers.contains_key(header::LOCATION));
    f.ended(&session).await
}

pub(super) async fn upstream(f: &Fixture) -> TestResult {
    confirm_upstream(f, false).await?;
    confirm_upstream(f, true).await
}

async fn confirm_upstream(f: &Fixture, html: bool) -> TestResult {
    let caller_state = "signed out / + 確認";
    let upstream = crate::web::auth_session::UpstreamLogoutSession {
        issuer: "https://upstream.example".into(),
        end_session_endpoint: Some("https://upstream.example/logout".into()),
        back_channel: false,
        session_hint_claim: Some("sid".into()),
        session_hint_value: Some("current-upstream-session".into()),
        recovery_policy: crate::upstream::UpstreamLogoutRecoveryPolicy::ForcePromptLogin,
        team_id: None,
        tenant_id: None,
        environment_id: None,
        connection_id: None,
    };
    let session = f.session("upstream-user", Some(upstream)).await?;
    let other_session = f.session("upstream-user", None).await?;
    let tx = f
        .start(
            Method::GET,
            &[
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", caller_state),
            ],
            Some(&session.id),
        )
        .await?;
    let client = redis::Client::open(std::env::var("AEGAEON_TEST_REDIS_URL")?)?;
    let mut conn = client.get_connection()?;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{}*", f.relay_prefix))
        .query(&mut conn)?;
    assert!(keys.is_empty(), "no relay before confirmation");
    tx.show(&f.state, Some(&session.id)).await?;
    let mut request = tx.choice_request(&f.state, Some(&session.id), "confirm")?;
    if html {
        request
            .headers_mut()
            .insert(header::ACCEPT, "text/html".parse()?);
    }
    let done = send_request(&f.state, request).await?;
    let target = if html {
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        assert!(done.headers[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("text/html"));
        assert!(!done.headers.contains_key(header::LOCATION));
        let (_, link) = done
            .body
            .split_once("id=\"aegaeon-continuation\" href=\"")
            .ok_or("continuation link")?;
        let (href, _) = link.split_once('"').ok_or("continuation URL")?;
        url::Url::parse(&href.replace("&amp;", "&"))?
    } else {
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
        url::Url::parse(done.headers[header::LOCATION].to_str()?)?
    };
    assert_eq!(
        target.origin().ascii_serialization(),
        "https://upstream.example"
    );
    assert_eq!(target.path(), "/logout");
    assert!(target
        .query_pairs()
        .any(|(k, v)| k == "logout_hint" && v == "current-upstream-session"));
    let token = target
        .query_pairs()
        .find(|(k, _)| k == "state")
        .ok_or("relay state")?
        .1
        .into_owned();
    assert!(!token.is_empty());
    assert_ne!(token, caller_state);
    let callback_uri = target
        .query_pairs()
        .find(|(k, _)| k == "post_logout_redirect_uri")
        .ok_or("upstream return URI")?
        .1;
    let mut callback = url::Url::parse(&callback_uri)?;
    assert_eq!(
        callback.origin(),
        url::Url::parse(&f.state.base_url)?.origin()
    );
    assert_eq!(callback.path(), "/oauth/upstream/logout/callback");
    callback.query_pairs_mut().append_pair("state", &token);
    let returned = send(
        &f.state,
        Method::GET,
        &callback[url::Position::BeforePath..],
        None,
        None,
        "",
    )
    .await?;
    assert_eq!(returned.status, StatusCode::FOUND);
    let mut location = url::Url::parse(returned.headers[header::LOCATION].to_str()?)?;
    assert_eq!(
        location.query_pairs().into_owned().collect::<Vec<_>>(),
        [("state".to_owned(), caller_state.to_owned())]
    );
    location.set_query(None);
    assert_eq!(location.as_str(), REDIRECT);
    let mut cleared = Vec::new();
    for header in done.headers.get_all(header::SET_COOKIE) {
        let mut parts = header.to_str()?.split(';').map(str::trim);
        let (name, value) = parts
            .next()
            .and_then(|cookie| cookie.split_once('='))
            .ok_or("session cookie")?;
        assert!(value.is_empty() && parts.any(|attribute| attribute == "Max-Age=0"));
        cleared.push(name);
    }
    cleared.sort_unstable();
    assert_eq!(
        cleared,
        [
            "__Host-aegaeon-logout",
            crate::web::AUTH_SESSION_COOKIE_NAME
        ]
    );
    f.ended(&session).await?;
    f.intact(&other_session).await
}

pub(super) async fn locale(f: &Fixture, replica: &crate::web::AppState) -> TestResult {
    use axum::{body::Body, http::Request};
    for (method, preferences, browser_language, decision) in [
        (Method::GET, "ui_locales=fr%20ja-JP%20en", "en", "cancel"),
        (Method::GET, "", "ja", "confirm"),
        (Method::POST, "ui_locales=ja-JP", "en", "confirm"),
    ] {
        let start = if method == Method::POST {
            Request::post("/logout")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT_LANGUAGE, browser_language)
                .body(Body::from(preferences))?
        } else {
            Request::get(format!("/logout?{preferences}"))
                .header(header::ACCEPT_LANGUAGE, browser_language)
                .body(Body::empty())?
        };
        let started = send_request(&f.state, start).await?;
        assert_eq!(started.status, StatusCode::SEE_OTHER);
        let location = started.headers[header::LOCATION].to_str()?;
        let cookie = started.headers[header::SET_COOKIE]
            .to_str()?
            .split(';')
            .next()
            .ok_or("cookie")?;
        let transaction = location.split_once('=').ok_or("transaction")?.1;
        let display = Request::get(location)
            .header(header::COOKIE, cookie)
            .header(header::ACCEPT_LANGUAGE, "en")
            .body(Body::empty())?;
        let shown = send_request(replica, display).await?;
        assert_eq!(shown.status, StatusCode::OK);
        assert!(shown.body.contains(r#"<html lang="ja">"#));
        let form =
            serde_urlencoded::to_string([("transaction", transaction), ("decision", decision)])?;
        let submit = Request::post("/logout/confirm")
            .header(header::COOKIE, cookie)
            .header(header::ACCEPT_LANGUAGE, "en")
            .header(header::ORIGIN, replica.issuer.as_str())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))?;
        let complete = send_request(replica, submit).await?;
        assert_eq!(complete.status, StatusCode::OK);
        assert!(complete.body.contains(r#"<html lang="ja">"#));
    }
    Ok(())
}
