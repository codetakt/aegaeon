//! A delayed real COMMIT can be unknown to the caller without granting a session.
use super::*;
use std::time::Instant;

fn marker(user: Uuid) -> i64 {
    i64::from(u32::from_be_bytes(user.as_bytes()[..4].try_into().unwrap_or([0; 4])) & 0x7fff_ffff)
}

fn name(user: Uuid) -> String {
    format!("totp_http_delay_{}", user.simple())
}

async fn install(admin: &sqlx::PgPool, user: Uuid) -> TestResult {
    let name = name(user);
    // There can be multiple deferred row events. Sleep only once in this
    // transaction; the custom setting and advisory marker end with it.
    let sql = format!(
        "CREATE FUNCTION aegaeon.{name}() RETURNS trigger LANGUAGE plpgsql AS $delay$\
         BEGIN IF NEW.end_user_id='{user}'::uuid AND \
         current_setting('aegaeon.{name}',true) IS DISTINCT FROM '1' THEN \
         PERFORM set_config('aegaeon.{name}','1',true); \
         PERFORM pg_advisory_xact_lock(576,{marker}); \
         RAISE LOG 'owned delayed TOTP COMMIT %, statement_timeout=%', TG_NAME,current_setting('statement_timeout'); \
         PERFORM pg_sleep(8); END IF; RETURN NEW; END; $delay$; \
         CREATE CONSTRAINT TRIGGER {name} AFTER INSERT OR UPDATE \
         ON aegaeon.end_user_totp_replay_state DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION aegaeon.{name}();",
        marker = marker(user)
    );
    sqlx::raw_sql(&sql).execute(admin).await?;
    Ok(())
}

async fn sleeping_commit(admin: &sqlx::PgPool, user: Uuid) -> TestResult<Option<i32>> {
    Ok(sqlx::query_scalar(
        "SELECT a.pid FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid
         WHERE a.datname=current_database() AND l.locktype='advisory'
           AND l.classid::bigint=576 AND l.objid::bigint=$1 AND l.objsubid=2
           AND l.granted AND a.state='active' AND upper(trim(a.query))='COMMIT'
           AND a.wait_event='PgSleep'",
    )
    .bind(marker(user))
    .fetch_optional(admin)
    .await?)
}

async fn observe(admin: &sqlx::PgPool, user: Uuid) -> TestResult<i32> {
    let started = Instant::now();
    let pid = loop {
        if let Some(pid) = sleeping_commit(admin, user).await? {
            break pid;
        }
        if started.elapsed() >= Duration::from_secs(4) {
            return Err("owned PostgreSQL COMMIT did not enter the delayed trigger".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let sleeping = Instant::now();
    while sleeping_commit(admin, user).await? == Some(pid) {
        if sleeping.elapsed() >= Duration::from_secs(12) {
            return Err("owned delayed COMMIT did not stop within its supplier bound".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // PostgreSQL's statement deadline may interrupt COMMIT before the Rust
    // deadline. Do not weaken either deadline or require a particular winner.
    // The server log records its statement_timeout, and this receipt records
    // actual in-flight COMMIT/PgSleep observation and its duration.
    eprintln!("owned delayed-COMMIT receipt: pid={pid}, query=COMMIT, wait=PgSleep, observed_sleep_ms={}, configured_delay_ms=8000; classify deadline winner using PostgreSQL log", sleeping.elapsed().as_millis());
    Ok(pid)
}

async fn cleanup(admin: &sqlx::PgPool, user: Uuid) -> TestResult {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let active: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks
                 WHERE locktype='advisory' AND classid::bigint=576
                   AND objid::bigint=$1 AND objsubid=2 AND granted)",
            )
            .bind(marker(user))
            .fetch_one(admin)
            .await?;
            if !active {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let name = name(user);
        sqlx::raw_sql(&format!(
            "DROP TRIGGER IF EXISTS {name} ON aegaeon.end_user_totp_replay_state; \
             DROP FUNCTION IF EXISTS aegaeon.{name}();"
        ))
        .execute(admin)
        .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    Ok(())
}

async fn setup(
    state: &AppState,
    pool: &sqlx::PgPool,
    user: Uuid,
    browser: &mut Browser,
    subject: &str,
) -> TestResult<(String, String, u64)> {
    let manage = start_management(state, browser, subject).await?;
    let (seed, floor) = enroll(state, pool, user, browser, manage).await?;
    *browser = Browser::default();
    let query = serde_urlencoded::to_string([("acr", TOTP_ACR)])?;
    let begin = browser
        .request(state, &format!("/auth/login?{query}"), None, None)
        .await?;
    let csrf = field(&begin.body, "csrf_token")?;
    let page = browser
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
    if page.status != StatusCode::OK {
        return Err("owned primary proof failed before delay injection".into());
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let digits = code(&seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
    Ok((field(&page.body, "csrf_token")?, digits, floor))
}

async fn exercise(state: &AppState, pool: &sqlx::PgPool, user: Uuid, subject: &str) -> TestResult {
    let mut browser = Browser::default();
    let (csrf, digits, previous_floor) = setup(state, pool, user, &mut browser, subject).await?;
    let admin = crate::web::test_support::test_admin_pool(pool).await?;
    let result = async {
        if let Err(error) = install(&admin, user).await {
            cleanup(&admin, user).await?;
            return Err(error);
        }
        let started = Instant::now();
        let (observed, response) = tokio::join!(
            observe(&admin, user),
            tokio::time::timeout(Duration::from_secs(20), browser.post(
                state, "/auth/totp/verify", vec![("csrf_token", &csrf), ("code", &digits)]
            ))
        );
        // Cleanup precedes assertions and error propagation, including timeout.
        let removed = cleanup(&admin, user).await;
        removed?;
        let pid = observed?;
        let response = response??;
        eprintln!("owned delayed-COMMIT completion: pid={pid}, response={}, elapsed_ms={}", response.status, started.elapsed().as_millis());
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        private_html(&response)?;
        assert!(!browser.0.contains_key(SESSION));
        assert!(!browser.0.contains_key(super::super::super::pending::COOKIE));
        assert!(state.browser_auth.auth_sessions.try_list_for_user_async(subject.into()).await?.is_empty());
        let floor: i64 = sqlx::query_scalar("SELECT last_accepted_step FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1")
            .bind(user).fetch_one(pool).await?;
        // Either a committed advance or a rollback is permitted after an
        // unknown COMMIT; the existing floor must never move backwards.
        assert!(u64::try_from(floor)? >= previous_floor);
        eprintln!("owned delayed-COMMIT outcome: previous_floor={previous_floor}, observed_floor={floor}, session_count=0");
        Ok(())
    }.await;
    admin.close().await;
    result
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_delayed_commit_returns_no_authentication() -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let result = exercise(&state, &pool, user, &subject).await;
    pool.close().await;
    result
}
