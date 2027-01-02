//! Hosted form, proof-time, session-lifetime and compatibility regressions.
use super::*;
use crate::web::local_totp::{failure, pending};
use aegaeon_crypto::mac::{HmacSha1CompatKey, HmacSha256Key, TotpCompatibility};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_session_ttl_begins_on_completion() -> TestResult {
    let (mut state, pool, user, subject) = fixture().await?;
    let mut management = Browser::default();
    let manage = start_management(&state, &mut management, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut management, manage).await?;
    let policy = crate::management::types::PolicyDocument {
        auth_session_ttl_seconds: 60,
        ..Default::default()
    };
    let (mut browser, challenge) = password_login(&state, &subject, Some(TOTP_ACR)).await?;
    assert_eq!(challenge.status, StatusCode::OK);
    let mut proof = pending_from_browser(&state, &browser)?;
    let namespace =
        crate::config::RuntimeStateNamespace::from_environment_id(proof.password.environment_id());
    state.browser_auth.auth_sessions = Arc::new(AuthSessionStore::from_postgres(
        &policy,
        state.db_pool.clone(),
        &namespace,
    )?);
    // Model a 90-second user delay inside the five-minute window. Only
    // the sealed proof times are shifted. Publication uses the real clock.
    proof.primary_time -= 90;
    proof.expires -= 90;
    let sealed = proof
        .seal(
            state.device.totp_keys.as_deref().ok_or("keys")?,
            &state.issuer,
        )
        .map_err(|()| "pending seal")?;
    browser.0.insert(pending::COOKIE.into(), sealed);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let earliest = crate::web::now_epoch_secs()?;
    let digits = code(&seed, (floor + 1).max(earliest / 30))?;
    let csrf = field(&challenge.body, "csrf_token")?;
    let done = browser
        .post(
            &state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(done.status, StatusCode::OK);
    let sid = browser.0.get(SESSION).ok_or("no session")?;
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.clone())
        .await?
        .ok_or("expired")?;
    assert_eq!(session.auth_time_epoch_secs, proof.primary_time);
    assert!(session.created_at_epoch_secs >= earliest);
    assert_eq!(
        session.expires_at_epoch_secs,
        session.created_at_epoch_secs + 60
    );
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_error_messages_follow_status() -> TestResult {
    let (state, pool, _, _) = fixture().await?;
    for (locale, too_many, unavailable, refused) in [
        (
            "en",
            "Too many sign-in attempts",
            "temporarily unavailable",
            "This request cannot be completed",
        ),
        (
            "ja",
            "試行回数が上限",
            "現在ローカル認証を利用できません",
            "このリクエストは受け付けられません",
        ),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_LANGUAGE, locale.parse()?);
        for (status, expected) in [
            (StatusCode::TOO_MANY_REQUESTS, too_many),
            (StatusCode::SERVICE_UNAVAILABLE, unavailable),
            (StatusCode::FORBIDDEN, refused),
        ] {
            let response = failure(&state, &headers, status);
            assert_eq!(response.status(), status);
            let text = String::from_utf8(to_bytes(response.into_body(), 65536).await?.to_vec())?;
            assert!(text.contains(expected), "{locale} {status}");
            assert!(!text.contains("totp_invalid_code"));
        }
    }
    pool.close().await;
    Ok(())
}

async fn opt_in(state: &mut AppState, environment: bool, contract: bool) -> TestResult {
    Arc::make_mut(&mut state.cfg)
        .local_auth_policy
        .totp
        .allow_sha1_compatibility = environment;
    state.management = state
        .management
        .clone()
        .with_rc8_totp_sha1_contract_confirmed(contract);
    state.validate_subject_namespace().await?;
    Ok(())
}

async fn sha1_setup(state: &AppState, browser: &mut Browser, subject: &str) -> TestResult<Page> {
    let manage = start_management(state, browser, subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    browser
        .post(
            state,
            "/auth/totp/enroll",
            vec![("csrf_token", &csrf), ("algorithm", "SHA1")],
        )
        .await
}

fn legacy_code(key: &HmacSha1CompatKey, step: u64) -> TestResult<String> {
    let value = aegaeon_pure::local_auth::totp::truncate_six(&key.tag(step)).ok_or("legacy tag")?;
    Ok(format!("{value:06}"))
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_sha1_requires_both_opt_ins() -> TestResult {
    let (mut state, pool, user, subject) = fixture().await?;
    for (environment, contract) in [(true, false), (false, true)] {
        opt_in(&mut state, environment, contract).await?;
        let denied = sha1_setup(&state, &mut Browser::default(), &subject).await?;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert!(!denied.body.contains("<code"));
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(count, 0);
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_sha1_register_and_sign_in() -> TestResult {
    let (mut state, pool, user, subject) = fixture().await?;
    opt_in(&mut state, true, true).await?;
    let mut browser = Browser::default();
    let setup = sha1_setup(&state, &mut browser, &subject).await?;
    assert_eq!(setup.status, StatusCode::OK);
    let seed = decode_seed_with_length(&setup.body, 20)?;
    let key =
        HmacSha1CompatKey::new(&seed, &TotpCompatibility::from_policy(true, true)).ok_or("key")?;
    let floor = crate::web::now_epoch_secs()? / 30;
    let digits = legacy_code(&key, floor)?;
    let csrf = field(&setup.body, "csrf_token")?;
    let done = browser
        .post(
            &state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(done.status, StatusCode::OK);
    let algorithm: String = sqlx::query_scalar("SELECT algorithm FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1 AND revoked_at IS NULL")
        .bind(user).fetch_one(&pool).await?;
    assert_eq!(algorithm, "SHA1");
    assert!(!browser.0.contains_key(SESSION));
    let (mut login, challenge) = password_login(&state, &subject, Some(TOTP_ACR)).await?;
    assert_eq!(challenge.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let step = (crate::web::now_epoch_secs()? / 30).max(floor + 1);
    // Avoid accidental six-digit collisions with the accepted SHA-1 window.
    let valid = (step.saturating_sub(2)..=step + 2)
        .map(|n| legacy_code(&key, n))
        .collect::<TestResult<Vec<_>>>()?;
    let other = HmacSha256Key::new(&seed);
    let wrong = (step..step + 8)
        .find_map(|n| {
            let value =
                aegaeon_pure::local_auth::totp::truncate_six(&other.sign(&n.to_be_bytes()))?;
            let code = format!("{value:06}");
            (!valid.contains(&code)).then_some(code)
        })
        .ok_or("ambiguous test digits")?;
    let csrf = field(&challenge.body, "csrf_token")?;
    let rejected = login
        .post(
            &state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &wrong)],
        )
        .await?;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);
    assert!(!login.0.contains_key(SESSION));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let csrf = field(&rejected.body, "csrf_token")?;
    let digits = legacy_code(&key, step.max(crate::web::now_epoch_secs()? / 30))?;
    let accepted = login
        .post(
            &state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(accepted.status, StatusCode::OK);
    let sid = login.0.get(SESSION).ok_or("missing verified session")?;
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.clone())
        .await?
        .ok_or("session")?;
    assert_eq!(session.acr.as_deref(), Some(TOTP_ACR));
    assert_eq!(
        session.amr,
        Some(vec!["pwd".into(), "otp".into(), "mfa".into()])
    );
    pool.close().await;
    Ok(())
}
