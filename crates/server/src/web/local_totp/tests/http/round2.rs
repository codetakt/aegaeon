//! Round-2 enrollment, NAT, audit and production-session regressions.
use super::*;
use crate::web::local_totp::{pending::Pending, rate};
mod audit;
mod publication;
mod regressions;

async fn password_login(
    state: &AppState,
    subject: &str,
    requested: Option<&str>,
) -> TestResult<(Browser, Page)> {
    let mut browser = Browser::default();
    let query = serde_urlencoded::to_string(
        requested
            .into_iter()
            .map(|acr| ("acr", acr))
            .collect::<Vec<_>>(),
    )?;
    let start = browser
        .request(state, &format!("/auth/login?{query}"), None, None)
        .await?;
    let csrf = field(&start.body, "csrf_token")?;
    let mut form = vec![
        ("identifier", subject),
        ("password", password()),
        ("csrf_token", &csrf),
    ];
    if let Some(acr) = requested {
        form.push(("acr", acr));
    }
    let result = browser
        .request(
            state,
            "/auth/login",
            Some(form),
            requested.map(|_| state.issuer.as_str()),
        )
        .await?;
    Ok((browser, result))
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_password_cannot_inline_enroll_or_claim_mfa() -> TestResult {
    let (mut state, pool, _, subject) = fixture().await?;
    for required in [false, true] {
        if required {
            Arc::make_mut(&mut state.cfg)
                .local_auth_policy
                .minimum_profile = Some(LocalAuthProfile::PasswordPlusTotp);
        }
        state.validate_subject_namespace().await?;
        let (browser, response) = password_login(&state, &subject, Some(TOTP_ACR)).await?;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
        assert!(!browser.0.contains_key(SESSION));
        assert!(!browser
            .0
            .contains_key(crate::web::local_totp::pending::COOKIE));
        assert!(!response.body.contains("/auth/totp/enroll"));
    }
    let mut browser = Browser::default();
    let first = browser.request(&state, "/auth/totp", None, None).await?;
    let csrf = field(&first.body, "csrf_token")?;
    let denied = browser
        .post(
            &state,
            "/auth/totp/start",
            vec![
                ("identifier", &subject),
                ("password", password()),
                ("csrf_token", &csrf),
            ],
        )
        .await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(!browser
        .0
        .contains_key(crate::web::local_totp::pending::COOKIE));
    assert!(!denied.body.contains("<code"));
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_optional_password_login_does_not_require_origin() -> TestResult
{
    let (state, pool, _, subject) = fixture().await?;
    let (browser, response) = password_login(&state, &subject, None).await?;
    assert_eq!(response.status, StatusCode::OK);
    assert!(browser.0.contains_key(SESSION));
    assert!(!browser
        .0
        .contains_key(crate::web::local_totp::pending::COOKIE));
    pool.close().await;
    Ok(())
}

fn pending_from_browser(state: &AppState, browser: &Browser) -> TestResult<Pending> {
    Ok(Pending::open(
        browser
            .0
            .get(crate::web::local_totp::pending::COOKIE)
            .ok_or("pending")?,
        state.device.totp_keys.as_deref().ok_or("keys")?,
        &state.issuer,
        i64::try_from(crate::web::now_epoch_secs()?)?,
    )
    .map_err(|()| "pending open")?)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_backoff_does_not_block_another_account_on_shared_nat(
) -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    start_management(&state, &mut browser, &subject).await?;
    let attacker = pending_from_browser(&state, &browser)?;
    let other = Uuid::new_v4();
    let second_subject = format!("totp-nat-{other}");
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(other)
    .bind(attacker.password.environment_id())
    .bind(&second_subject)
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash) VALUES($1,$2)")
        .bind(other).bind(crate::local_credentials::hash_password(password())?).execute(&pool).await?;
    let mut browser2 = Browser::default();
    start_management(&state, &mut browser2, &second_subject).await?;
    let mut peer = pending_from_browser(&state, &browser2)?;
    // Even a deliberately shared device nonce is account-bound for backoff.
    peer.device.clone_from(&attacker.device);
    sqlx::query("INSERT INTO aegaeon.end_user_totp_replay_state(environment_id,end_user_id,consecutive_failures) VALUES($1,$2,6)")
        .bind(attacker.password.environment_id()).bind(user).execute(&pool).await?;
    let remote = SocketAddr::from(([127, 0, 0, 1], 12345));
    assert!(rate::admit(&state, &HeaderMap::new(), remote, &attacker)
        .await
        .map_err(|()| "attacker budget")?);
    // More denied retries than the entire 60-request IP allowance.
    for _ in 0..65 {
        assert!(!rate::admit(&state, &HeaderMap::new(), remote, &attacker)
            .await
            .map_err(|()| "account backoff")?);
    }
    assert!(rate::admit(&state, &HeaderMap::new(), remote, &peer)
        .await
        .map_err(|()| "peer budget")?);
    assert!(!rate::admit(&state, &HeaderMap::new(), remote, &attacker)
        .await
        .map_err(|()| "repeat budget")?);
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_primary_password_budget_is_shared_with_login_and_audited(
) -> TestResult {
    let (state, pool, _, subject) = fixture().await?;
    let remote = SocketAddr::from(([127, 0, 0, 1], 12345));
    let limit_subject = state
        .transport
        .rate_limit_subject(Some(remote), &HeaderMap::new())
        .map_err(|_| "rate subject")?;
    let keys = crate::web::local_auth_support::login_rate_limit_keys_for_subject(
        "local-login",
        &limit_subject,
        &subject,
    );
    let mut browser = Browser::default();
    let start = browser.request(&state, "/auth/totp", None, None).await?;
    let csrf = field(&start.body, "csrf_token")?;
    let wrong = Uuid::new_v4().to_string();
    let response = browser
        .post(
            &state,
            "/auth/totp/start",
            vec![
                ("identifier", &subject),
                ("password", &wrong),
                ("csrf_token", &csrf),
            ],
        )
        .await?;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    private_html(&response)?;
    assert!(response.body.contains(r#"action="/auth/totp/start""#));
    assert!(!response.body.contains(r#"action="/auth/login""#));
    let retry = field(&response.body, "csrf_token")?;
    assert_ne!(csrf, retry);
    assert_eq!(
        browser.0.get(crate::web::local_totp::pending::CSRF),
        Some(&retry)
    );
    let manage = browser
        .post(
            &state,
            "/auth/totp/start",
            vec![
                ("csrf_token", &retry),
                ("identifier", &subject),
                ("password", password()),
            ],
        )
        .await?;
    assert_eq!(manage.status, StatusCode::OK);
    assert!(manage.body.contains(r#"action="/auth/totp/enroll""#));
    assert!(!browser.0.contains_key(SESSION));
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM aegaeon.audit_events WHERE event_type='auth.local.login.failed.v1' AND environment_id=(SELECT environment_id FROM aegaeon.end_users WHERE subject=$1)")
        .bind(&subject).fetch_one(&pool).await?;
    assert_eq!(n, 1);
    for _ in 0..8 {
        assert!(
            crate::web::local_auth_support::login_rate_limit_allows_async(
                state.device.local_login_rate_limiter.clone(),
                keys.to_vec()
            )
            .await?
        );
    }
    let start = browser.request(&state, "/auth/totp", None, None).await?;
    let csrf = field(&start.body, "csrf_token")?;
    assert_eq!(
        browser
            .post(
                &state,
                "/auth/totp/start",
                vec![
                    ("identifier", &subject),
                    ("password", password()),
                    ("csrf_token", &csrf)
                ]
            )
            .await?
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_retired_history_requires_recovery_without_setup_key(
) -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    let manage = start_management(&state, &mut browser, &subject).await?;
    enroll(&state, &pool, user, &mut browser, manage).await?;
    let pending_browser = lifecycle::manage_enrolled(&state, &mut browser, &subject).await?;
    assert_eq!(pending_browser.status, StatusCode::OK);
    let pending = pending_from_browser(&state, &browser)?;
    let (id, revision) = pending.expected.ok_or("factor")?;
    crate::local_credentials::factors::AccountFactors::new(
        pool.clone(),
        pending.password.environment_id(),
        user,
    )
    .revoke(
        crate::local_credentials::factors::FactorKind::Totp,
        crate::local_credentials::factors::Incarnation { id, revision },
        i64::try_from(crate::web::now_epoch_secs()?)?,
    )
    .await?;
    let first = browser.request(&state, "/auth/totp", None, None).await?;
    let csrf = field(&first.body, "csrf_token")?;
    let denied = browser
        .post(
            &state,
            "/auth/totp/start",
            vec![
                ("identifier", &subject),
                ("password", password()),
                ("csrf_token", &csrf),
            ],
        )
        .await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(denied.body.contains("totp_recovery_required"));
    assert!(!denied.body.contains("/auth/totp/enroll"));
    assert!(!denied.body.contains("<code"));
    assert!(!browser
        .0
        .contains_key(crate::web::local_totp::pending::COOKIE));
    pool.close().await;
    Ok(())
}
