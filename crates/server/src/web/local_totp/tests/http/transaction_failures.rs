//! A real deferred database failure must never turn a valid OTP into a session.
use super::*;

async fn fault(pool: &sqlx::PgPool, user: Uuid, enabled: bool) -> TestResult {
    let suffix = user.simple().to_string();
    let name = format!("totp_http_fault_{suffix}");
    let sql = if enabled {
        format!("CREATE FUNCTION aegaeon.{name}() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.end_user_id='{user}'::uuid THEN RAISE EXCEPTION 'owned deferred ceremony failure'; END IF; RETURN NEW; END; $fault$; CREATE CONSTRAINT TRIGGER {name} AFTER INSERT OR UPDATE ON aegaeon.end_user_totp_replay_state DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION aegaeon.{name}();")
    } else {
        format!("DROP TRIGGER IF EXISTS {name} ON aegaeon.end_user_totp_replay_state; DROP FUNCTION IF EXISTS aegaeon.{name}();")
    };
    // The URL supplies only the administrator identity. The selected fixture
    // pool mechanically supplies its actual owned database, avoiding writes to
    // the administrator URL's default database or changes to runtime grants.
    let admin = crate::web::test_support::test_admin_pool(pool).await?;
    let result = sqlx::raw_sql(&sql).execute(&admin).await;
    admin.close().await;
    result?;
    Ok(())
}

async fn rejected_confirm(
    state: &AppState,
    pool: &sqlx::PgPool,
    user: Uuid,
    subject: &str,
) -> TestResult {
    let mut browser = Browser::default();
    let manage = start_management(state, &mut browser, subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    let setup = browser
        .post(
            state,
            "/auth/totp/enroll",
            vec![("csrf_token", &csrf), ("algorithm", "SHA256")],
        )
        .await?;
    assert_eq!(setup.status, StatusCode::OK);
    let seed = decode_seed(&setup.body)?;
    let digits = code(&seed, crate::web::now_epoch_secs()? / 30)?;
    let csrf = field(&setup.body, "csrf_token")?;
    fault(pool, user, true).await?;
    let result = browser
        .post(
            state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await;
    fault(pool, user, false).await?;
    let failed = result?;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    private_html(&failed)?;
    assert!(!browser.0.contains_key(SESSION));
    assert!(!browser.0.contains_key(super::super::super::pending::COOKIE));
    let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1),(SELECT count(*) FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1)")
        .bind(user).fetch_one(pool).await?;
    assert_eq!(
        counts,
        (0, 0),
        "failed COMMIT must roll back factor and replay budget"
    );
    Ok(())
}

async fn rejected_verify(
    state: &AppState,
    pool: &sqlx::PgPool,
    user: Uuid,
    subject: &str,
    seed: &[u8],
    floor: u64,
) -> TestResult {
    let mut browser = Browser::default();
    let query = serde_urlencoded::to_string([("acr", TOTP_ACR)])?;
    let begin = browser
        .request(state, &format!("/auth/login?{query}"), None, None)
        .await?;
    let csrf = field(&begin.body, "csrf_token")?;
    let verify = browser
        .post(
            state,
            "/auth/login",
            vec![
                ("identifier", subject),
                ("password", password()),
                ("csrf_token", &csrf),
                ("acr", TOTP_ACR),
            ],
        )
        .await?;
    assert_eq!(verify.status, StatusCode::OK);
    assert!(!browser.0.contains_key(SESSION));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let digits = code(seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
    let csrf = field(&verify.body, "csrf_token")?;
    fault(pool, user, true).await?;
    let result = browser
        .post(
            state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await;
    fault(pool, user, false).await?;
    let failed = result?;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    private_html(&failed)?;
    assert!(!browser.0.contains_key(SESSION));
    let current: i64 = sqlx::query_scalar(
        "SELECT last_accepted_step FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(u64::try_from(current)?, floor);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_commit_failures_publish_no_session() -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    rejected_confirm(&state, &pool, user, &subject).await?;
    // The private account budget survives the first failed request's admission.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut browser = Browser::default();
    let manage = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, manage).await?;
    rejected_verify(&state, &pool, user, &subject, &seed, floor).await?;
    pool.close().await;
    Ok(())
}
