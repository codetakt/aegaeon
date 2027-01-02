//! Lifecycle audits are atomic; failure observations never contain the seed.
use super::*;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_audit_failure_rolls_back_enrollment_and_replay_floor(
) -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    let manage = start_management(&state, &mut browser, &subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    let setup = browser
        .post(&state, "/auth/totp/enroll", vec![("csrf_token", &csrf)])
        .await?;
    let seed = decode_seed(&setup.body)?;
    let csrf = field(&setup.body, "csrf_token")?;
    let digits = code(&seed, crate::web::now_epoch_secs()? / 30)?;
    let name = format!("totp_audit_fault_{}", user.simple());
    let admin = crate::web::test_support::test_admin_pool(&pool).await?;
    sqlx::raw_sql(&format!("CREATE FUNCTION aegaeon.{name}() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.target_id='{user}' AND NEW.event_type='auth.local.totp.enrolled.v1' THEN RAISE EXCEPTION 'owned audit failure'; END IF; RETURN NEW; END; $f$; CREATE TRIGGER {name} BEFORE INSERT ON aegaeon.audit_events FOR EACH ROW EXECUTE FUNCTION aegaeon.{name}();")).execute(&admin).await?;
    let response = browser
        .post(
            &state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await;
    let cleanup = sqlx::raw_sql(&format!(
        "DROP TRIGGER {name} ON aegaeon.audit_events; DROP FUNCTION aegaeon.{name}();"
    ))
    .execute(&admin)
    .await;
    admin.close().await;
    cleanup?;
    let response = response?;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!browser.0.contains_key(SESSION));
    let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1),(SELECT count(*) FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1)").bind(user).fetch_one(&pool).await?;
    assert_eq!(counts, (0, 0));
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_lockout_has_distinct_response_and_secret_free_audit(
) -> TestResult {
    let (mut state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    let manage = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, manage).await?;
    let mut login = Browser::default();
    let query = serde_urlencoded::to_string([("acr", TOTP_ACR)])?;
    let start = login
        .request(&state, &format!("/auth/login?{query}"), None, None)
        .await?;
    let csrf = field(&start.body, "csrf_token")?;
    let verify = login
        .post(
            &state,
            "/auth/login",
            vec![
                ("identifier", &subject),
                ("password", password()),
                ("csrf_token", &csrf),
                ("acr", TOTP_ACR),
            ],
        )
        .await?;
    assert_eq!(verify.status, StatusCode::OK);
    Arc::make_mut(&mut state.cfg)
        .local_auth_policy
        .recovery_lockout
        .max_failed_attempts = 1;
    state.validate_subject_namespace().await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let csrf = field(&verify.body, "csrf_token")?;
    let digits = code(&seed, floor)?; // A consumed step is always rejected.
    let locked = login
        .post(
            &state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.body.contains("too_many_attempts"));
    assert!(!login.0.contains_key(SESSION));
    let events:Vec<(String,serde_json::Value)>=sqlx::query_as("SELECT event_type,data FROM aegaeon.audit_events WHERE target_id=$1 AND event_type LIKE 'auth.local.totp.%'").bind(user.to_string()).fetch_all(&pool).await?;
    for required in [
        "auth.local.totp.enrolled.v1",
        "auth.local.totp.failed.v1",
        "auth.local.totp.locked.v1",
    ] {
        assert!(events.iter().any(|(event, _)| event == required));
    }
    for (_, data) in events {
        let object = data.as_object().ok_or("audit object")?;
        assert!(object
            .keys()
            .all(|key| ["factor", "previous", "current"].contains(&key.as_str())));
        assert!(!data
            .to_string()
            .contains(&*crate::web::local_totp::pending::seed_base32(&seed)));
    }
    pool.close().await;
    Ok(())
}
