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

pub(in crate::web) fn reviewed_pages(presentation: Presentation<'_>) -> Vec<(String, Response)> {
    let id = Uuid::from_u128(41);
    let approval = approvals::Overview {
        id,
        client_identifier: "calendar".into(),
        grant_kind: "organization_offline".into(),
        token_resource: "https://resource.example.test".into(),
        rar_audience: Some("https://resource.example.test".into()),
        organization_id: Some(Uuid::from_u128(42)),
        scopes: vec!["openid".into()],
        privileges: vec!["calendar.read".into()],
        expires_at: 1_800_000_000,
    };
    let confirm = rendering::confirm(presentation, &approval, "fixture", "fixture");
    let list = rendering::list(
        presentation,
        &approvals::ApprovalPage {
            items: vec![approval],
            next_after: Some(id),
        },
    );
    vec![(PATH.into(), list), (format!("{PATH}/{id}"), confirm)]
}

async fn account(state: &AppState) -> TestResult<(Uuid, String, i64)> {
    account_with_age(state, 0).await
}

async fn account_with_age(state: &AppState, age: u64) -> TestResult<(Uuid, String, i64)> {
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
            AuthSessionTimes::local(
                crate::util::now_unix_epoch_secs()?
                    .checked_sub(age)
                    .ok_or("test session age")?,
            ),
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

#[tokio::test]
#[ignore = "requires PostgreSQL to hold the approval lock across real browser session expiry"]
async fn pg_saved_permissions_revoke_rolls_back_if_the_session_expires_during_a_lock_wait(
) -> TestResult {
    let pool = test_pg_pool().await?.ok_or("test database required")?;
    let admin = crate::web::test_support::test_admin_pool(&pool).await?;
    let env = setup_test_environment(&pool).await?;
    let mut state = test_app_state(pool.clone(), &env).await?;
    let namespace =
        crate::config::RuntimeStateNamespace::from_generation(env.environment_id, Uuid::new_v4());
    state.browser_auth.auth_sessions = std::sync::Arc::new(
        crate::web::AuthSessionStore::postgres_for_contact_tests(pool.clone(), &namespace),
    );
    let age = state
        .browser_auth
        .auth_sessions
        .cookie_ttl_secs()
        .checked_sub(3)
        .ok_or("session ttl")?;
    let (user, sid, revision) = account_with_age(&state, age).await?;
    let mut authority = register(&pool, env.environment_id, user).await?;
    authority.identity_revision = revision;
    let mut create = pool.begin().await?;
    let approvals::Decision::Remembered(id) =
        approvals::remember(&mut create, &authority, &ceiling(), 3600).await?
    else {
        return Err("expected saved approval".into());
    };
    create.commit().await?;
    let mut reader = pool.begin().await?;
    assert!(
        approvals::lock_live(&mut reader, &authority, Some(id), &ceiling())
            .await?
            .is_some()
    );
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *reader)
        .await?;
    let browser = identity::Browser { sid: sid.clone() };
    let token_digest = aegaeon_crypto::hash::sha256_digest(sid.as_bytes());
    let (status, observed) = tokio::join!(
        fetch(&state, &browser, Some(id), None, Method::POST),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(2),async {
                loop {
                    let blocked:bool=sqlx::query_scalar(
                        "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query ILIKE '%UPDATE aegaeon.remembered_consents%')"
                    ).bind(holder).fetch_one(&admin).await?;
                    if blocked { return Ok::<_,sqlx::Error>(()); }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }).await??;
            sqlx::query("SELECT pg_sleep(GREATEST(0,extract(epoch FROM expires_at-clock_timestamp()))+0.02) FROM aegaeon.runtime_browser_sessions WHERE token_digest=$1")
                .bind(token_digest.as_slice()).execute(&admin).await?;
            reader.commit().await?;
            TestResult::Ok(())
        }
    );
    observed?;
    assert!(matches!(status, Err(StatusCode::UNAUTHORIZED)));
    let mut read = pool.begin().await?;
    assert!(
        approvals::lock_live(&mut read, &authority, Some(id), &ceiling())
            .await?
            .is_some()
    );
    read.rollback().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; account cutoff must fence listing and exact-row revocation"]
async fn pg_saved_permissions_account_cutoff_refuses_old_session_reads_and_mutation() -> TestResult
{
    let pool = test_pg_pool().await?.ok_or("PostgreSQL")?;
    let env = setup_test_environment(&pool).await?;
    let mut state = test_app_state(pool.clone(), &env).await?;
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id);
    state.browser_auth.auth_sessions = std::sync::Arc::new(
        crate::web::AuthSessionStore::postgres_for_contact_tests(state.db_pool.clone(), &namespace),
    );
    let (user, sid, revision) = account_with_age(&state, 5).await?;
    let mut authority = register(&state.db_pool, env.environment_id, user).await?;
    authority.identity_revision = revision;
    let mut tx = state.db_pool.begin().await?;
    let approvals::Decision::Remembered(id) =
        approvals::remember(&mut tx, &authority, &ceiling(), 3600).await?
    else {
        return Err("approval".into());
    };
    tx.commit().await?;
    let path = format!("{PATH}/{id}");
    let cookie = format!("{}={sid}", crate::web::AUTH_SESSION_COOKIE_NAME);
    assert_eq!(
        request(&state, PATH, &cookie, None, "en").await?.status(),
        StatusCode::OK
    );
    let form = request(&state, &path, &cookie, None, "en").await?;
    let csrf_cookie = form.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .ok_or("csrf cookie")?
        .to_owned();
    let contents = html(form).await?;
    let body = serde_urlencoded::to_string([
        ("csrf_token", hidden(&contents, "csrf_token")?),
        ("confirmation", hidden(&contents, "confirmation")?),
    ])?;
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid)
        .await?
        .ok_or("session")?;
    sqlx::query("UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1")
        .bind(user)
        .bind(i64::try_from(session.auth_time_epoch_secs)?)
        .execute(&state.db_pool)
        .await?;
    let unchanged: i64 = sqlx::query_scalar(
        "SELECT organization_identity_revision FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&state.db_pool)
    .await?;
    assert_eq!(unchanged, revision);
    assert_eq!(
        request(&state, PATH, &cookie, None, "en").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&state, &path, &cookie, None, "en").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let result = request(
        &state,
        &path,
        &format!("{cookie}; {csrf_cookie}"),
        Some((&state.issuer, &body)),
        "en",
    )
    .await?;
    assert!(matches!(
        result.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));
    let live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM aegaeon.remembered_consents WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&state.db_pool)
    .await?;
    assert!(live);
    pool.close().await;
    Ok(())
}
