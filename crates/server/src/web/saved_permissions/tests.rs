use super::*;
use crate::{
    local_credentials::{authenticate_local_user, hash_password},
    remembered_consent::tests::{ceiling, register},
    web::{
        auth_session::{AuthSessionTimes, SessionAuthentication},
        test_support::{setup_test_environment, test_app_state, test_pg_pool, TestResult},
    },
};
use axum::response::Response;
use tower::ServiceExt;

async fn account(state: &AppState) -> TestResult<(Uuid, String, i64)> {
    let user = Uuid::new_v4();
    let subject = user.to_string();
    let password = Uuid::new_v4().to_string();
    let hashed = hash_password(&password)?;
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(state.environment_id)
    .bind(&subject)
    .execute(&state.db_pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(&hashed).execute(&state.db_pool).await?;
    let auth = authenticate_local_user(&state.db_pool, &state.issuer, &subject, &password)
        .await?
        .ok_or("local sign-in")?
        .authority;
    let revision = auth.identity_revision();
    let sid = state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            subject,
            AuthSessionTimes::local(crate::util::now_unix_epoch_secs()?),
            SessionAuthentication {
                local: Some(auth),
                ..Default::default()
            },
        )
        .await?
        .ok_or("session")?;
    Ok((user, sid, revision))
}

async fn request(
    state: &AppState,
    path: &str,
    cookies: &str,
    post: Option<(&str, &str)>,
    language: &str,
) -> TestResult<Response> {
    let mut request = Request::builder()
        .uri(path)
        .header(header::COOKIE, cookies)
        .header(header::ACCEPT_LANGUAGE, language);
    let body = if let Some((origin, data)) = post {
        request = request
            .method(Method::POST)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        data
    } else {
        ""
    };
    let mut req = request.body(Body::from(body.to_owned()))?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));
    Ok(crate::web::router::build_router(state.clone())
        .oneshot(req)
        .await?)
}
async fn html(r: Response) -> TestResult<String> {
    Ok(String::from_utf8(
        to_bytes(r.into_body(), 65536).await?.to_vec(),
    )?)
}
fn hidden<'a>(html: &'a str, field: &str) -> TestResult<&'a str> {
    let marker = format!("name=\"{field}\" value=\"");
    html.split_once(&marker)
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(value, _)| value)
        .ok_or_else(|| "hidden form field".into())
}

#[tokio::test]
#[ignore = "requires PostgreSQL for browser sessions, CSRF and durable permissions"]
async fn pg_saved_permissions_list_and_revoke_only_the_current_users_approval() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("test database required")?;
    let env = setup_test_environment(&pool).await?;
    let mut state = test_app_state(pool.clone(), &env).await?;
    let namespace =
        crate::config::RuntimeStateNamespace::from_generation(env.environment_id, Uuid::new_v4());
    state.browser_auth.auth_sessions = std::sync::Arc::new(
        crate::web::AuthSessionStore::postgres_for_contact_tests(pool.clone(), &namespace),
    );
    state.device.local_auth_csrf_store = std::sync::Arc::new(
        crate::device_authz::CsrfTokenStore::from_postgres(pool, &namespace, "local-auth"),
    );
    let (user, sid, rev) = account(&state).await?;
    let (_, other, _) = account(&state).await?;
    let own_cookie = format!("{}={sid}", crate::web::AUTH_SESSION_COOKIE_NAME);
    let other_cookie = format!("{}={other}", crate::web::AUTH_SESSION_COOKIE_NAME);
    let mut authority = register(&state.db_pool, env.environment_id, user).await?;
    authority.identity_revision = rev;
    let mut tx = state.db_pool.begin().await?;
    let approvals::Decision::Remembered(id) =
        approvals::remember(&mut tx, &authority, &ceiling(), 3600).await?
    else {
        return Err("expected saved permission".into());
    };
    tx.commit().await?;
    let path = format!("{PATH}/{id}");
    assert_eq!(
        request(&state, PATH, "", None, "en").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    for (language, title) in [("ja", "保存したアクセス許可"), ("en", "Saved permissions")]
    {
        let r = request(&state, PATH, &own_cookie, None, language).await?;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        let page = html(r).await?;
        assert!(page.contains(title) && page.contains(&path));
        let page = html(request(&state, PATH, &other_cookie, None, language).await?).await?;
        assert!(!page.contains(&path));
    }
    assert_eq!(
        request(&state, &path, &other_cookie, None, "en")
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let form = request(&state, &path, &own_cookie, None, "ja").await?;
    assert_eq!(form.status(), StatusCode::OK);
    let csrf_cookie = form.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .ok_or("csrf cookie")?
        .to_owned();
    assert_eq!(form.headers()[header::REFERRER_POLICY], "same-origin");
    let contents = html(form).await?;
    let body = serde_urlencoded::to_string([
        ("csrf_token", hidden(&contents, "csrf_token")?),
        ("confirmation", hidden(&contents, "confirmation")?),
    ])?;
    let cookies = format!("{own_cookie}; {csrf_cookie}");
    let wrong = format!("{other_cookie}; {csrf_cookie}");
    assert_eq!(
        request(
            &state,
            &path,
            &cookies,
            Some(("https://another.example", &body)),
            "ja"
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&state, &path, &wrong, Some((&state.issuer, &body)), "ja")
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let done = request(&state, &path, &cookies, Some((&state.issuer, &body)), "ja").await?;
    assert_eq!(done.status(), StatusCode::OK);
    assert!(html(done).await?.contains("許可を取り消しました"));
    assert_eq!(
        request(&state, &path, &cookies, Some((&state.issuer, &body)), "ja")
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&state, &path, &own_cookie, None, "en")
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut read = state.db_pool.begin().await?;
    assert!(
        approvals::lock_live(&mut read, &authority, Some(id), &ceiling())
            .await?
            .is_none()
    );
    Ok(())
}
