//! Mounted self-service rotation and revocation keep the account replay floor.
use super::*;
use crate::local_credentials::factors::Incarnation;
use crate::local_credentials::LocalCredentialAuthority;

async fn factor(pool: &sqlx::PgPool, user: Uuid) -> TestResult<Incarnation> {
    let (id, revision): (Uuid, i64) = sqlx::query_as(
        "SELECT id,security_revision FROM aegaeon.end_user_totp_factors
         WHERE end_user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    Ok(Incarnation { id, revision })
}

async fn replay(pool: &sqlx::PgPool, user: Uuid) -> TestResult<(i64, i32, Option<i64>)> {
    Ok(sqlx::query_as(
        "SELECT last_accepted_step,consecutive_failures,locked_until
         FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?)
}

async fn seed_envelope(pool: &sqlx::PgPool, factor: Incarnation) -> TestResult<Vec<u8>> {
    Ok(
        sqlx::query_scalar("SELECT encrypted_seed FROM aegaeon.end_user_totp_factors WHERE id=$1")
            .bind(factor.id)
            .fetch_one(pool)
            .await?,
    )
}

pub(super) async fn manage_enrolled(
    state: &AppState,
    browser: &mut Browser,
    subject: &str,
) -> TestResult<Page> {
    let begin = browser.request(state, "/auth/totp", None, None).await?;
    assert_eq!(begin.status, StatusCode::OK);
    let csrf = field(&begin.body, "csrf_token")?;
    let manage = browser
        .post(
            state,
            "/auth/totp/start",
            vec![
                ("csrf_token", &csrf),
                ("identifier", subject),
                ("password", password()),
            ],
        )
        .await?;
    assert_eq!(manage.status, StatusCode::OK);
    private_html(&manage)?;
    assert!(manage.body.contains("action=\"/auth/totp/rotate\""));
    assert!(manage.body.contains("action=\"/auth/totp/revoke\""));
    assert!(!manage.body.contains("<code"));
    Ok(manage)
}

async fn factor_session(state: &AppState, subject: &str, totp: Incarnation) -> TestResult<String> {
    let password = crate::local_credentials::authenticate_local_user(
        &state.db_pool,
        &state.issuer,
        subject,
        password(),
    )
    .await?
    .ok_or("current primary password")?
    .authority;
    let authority = crate::web::local_totp::combine(&password, totp)?;
    Ok(state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            subject.into(),
            AuthSessionTimes::local(crate::web::now_epoch_secs()?),
            SessionAuthentication {
                acr: Some(TOTP_ACR.into()),
                amr: Some(authority.amr_strings()),
                local: Some(authority),
                ..Default::default()
            },
        )
        .await?
        .ok_or("factor-dependent session")?)
}

async fn live_session_authority(
    state: &AppState,
    pool: &sqlx::PgPool,
    sid: &str,
    subject: &str,
) -> TestResult<bool> {
    // The production PostgreSQL backend already refuses stale dependencies.
    let Some(session) = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.into())
        .await?
    else {
        return Ok(false);
    };
    let authority: LocalCredentialAuthority = session
        .local_authentication
        .ok_or("local session provenance")?;
    let mut connection = pool.acquire().await?;
    Ok(authority
        .current_under_policy_on(
            &mut connection,
            subject,
            Some(&state.cfg.effective_local_auth_policy()),
            None,
            false,
        )
        .await?)
}

async fn assert_retired(pool: &sqlx::PgPool, user: Uuid, expected: Incarnation) -> TestResult {
    let row: (i64, bool) = sqlx::query_as(
        "SELECT security_revision,revoked_at IS NOT NULL
         FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1 AND id=$2",
    )
    .bind(user)
    .bind(expected.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(row, (expected.revision.saturating_add(1), true));
    let claim: (Uuid, String) = sqlx::query_as(
        "SELECT end_user_id,factor_kind FROM aegaeon.end_user_retired_factor_ids
         WHERE factor_id=$1",
    )
    .bind(expected.id)
    .fetch_one(pool)
    .await?;
    assert_eq!(claim, (user, "totp".into()));
    Ok(())
}

async fn wait_for_window(minimum_step: u64) -> TestResult {
    let now = crate::web::now_epoch_secs()?;
    let minimum = minimum_step.checked_mul(30).ok_or("TOTP time bound")?;
    if minimum > now {
        let seconds = minimum - now;
        assert!(seconds <= 35, "only wait for the next protocol window");
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_rotation_and_revocation_preserve_two_axes() -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let password_sid = ambient_session(&state, &subject).await?;
    let password_session = state
        .browser_auth
        .auth_sessions
        .try_get_async(password_sid.clone())
        .await?
        .ok_or("password-only session")?;
    let before_account: (i64, i64) = sqlx::query_as(
        "SELECT organization_identity_revision,organization_reauthentication_after
         FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    let mut browser = Browser::default();
    browser.0.insert(SESSION.into(), password_sid.clone());
    let manage = start_management(&state, &mut browser, &subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    let setup = browser
        .post(
            &state,
            "/auth/totp/enroll",
            vec![("csrf_token", &csrf), ("algorithm", "SHA256")],
        )
        .await?;
    assert_eq!(setup.status, StatusCode::OK);
    private_html(&setup)?;
    let seed = decode_seed(&setup.body)?;
    let unconfirmed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(unconfirmed, 0);
    // Leave enough of a real protocol window for the subsequent old-factor
    // proof. No injected clock or database replay-floor edits are used.
    let now = crate::web::now_epoch_secs()?;
    if now % 30 > 20 {
        wait_for_window(now / 30 + 1).await?;
    }
    let current_step = crate::web::now_epoch_secs()? / 30;
    let initial_step = current_step.checked_sub(1).ok_or("TOTP clock")?;
    let csrf = field(&setup.body, "csrf_token")?;
    let digits = code(&seed, initial_step)?;
    let confirmed = browser
        .post(
            &state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(confirmed.status, StatusCode::OK);
    private_html(&confirmed)?;
    let old = factor(&pool, user).await?;
    let old_envelope = seed_envelope(&pool, old).await?;
    assert_eq!(
        replay(&pool, user).await?,
        (i64::try_from(initial_step)?, 0, None)
    );
    let old_sid = factor_session(&state, &subject, old).await?;
    assert!(live_session_authority(&state, &pool, &old_sid, &subject).await?);
    let manage = manage_enrolled(&state, &mut browser, &subject).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let proof_step = crate::web::now_epoch_secs()? / 30;
    let csrf = field(&manage.body, "csrf_token")?;
    let digits = code(&seed, proof_step)?;
    let rotate = browser
        .post(
            &state,
            "/auth/totp/rotate",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(rotate.status, StatusCode::OK);
    private_html(&rotate)?;
    let next_seed = decode_seed(&rotate.body)?;
    assert_ne!(next_seed, seed);
    assert_eq!(factor(&pool, user).await?, old);
    assert_eq!(seed_envelope(&pool, old).await?, old_envelope);
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(rows, 1, "displaying a rotation key must not persist it");
    assert_eq!(
        replay(&pool, user).await?,
        (i64::try_from(proof_step)?, 0, None)
    );

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let csrf = field(&rotate.body, "csrf_token")?;
    let reused = code(&next_seed, proof_step)?;
    let denied = browser
        .post(
            &state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &reused)],
        )
        .await?;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    assert_eq!(factor(&pool, user).await?, old);
    assert_eq!(seed_envelope(&pool, old).await?, old_envelope);
    assert_eq!(
        replay(&pool, user).await?,
        (i64::try_from(proof_step)?, 1, None)
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let csrf = field(&denied.body, "csrf_token")?;
    let next_step = proof_step + 1;
    let digits = code(&next_seed, next_step)?;
    let success = browser
        .post(
            &state,
            "/auth/totp/confirm",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(success.status, StatusCode::OK);
    private_html(&success)?;
    let current = factor(&pool, user).await?;
    assert_ne!(old.id, current.id);
    assert_eq!(
        replay(&pool, user).await?,
        (i64::try_from(next_step)?, 1, None)
    );
    assert_retired(&pool, user, old).await?;
    assert!(!live_session_authority(&state, &pool, &old_sid, &subject).await?);
    assert!(live_session_authority(&state, &pool, &password_sid, &subject).await?);
    let current_sid = factor_session(&state, &subject, current).await?;
    assert!(live_session_authority(&state, &pool, &current_sid, &subject).await?);

    let manage = manage_enrolled(&state, &mut browser, &subject).await?;
    // Confirmation consumed the +1 step. Reach its next eligible window
    // before proving +2 for revocation, retaining the existing floor/budget.
    wait_for_window(next_step).await?;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let revoke_step = (next_step + 1).max(crate::web::now_epoch_secs()? / 30);
    let csrf = field(&manage.body, "csrf_token")?;
    let digits = code(&next_seed, revoke_step)?;
    let revoked = browser
        .post(
            &state,
            "/auth/totp/revoke",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(revoked.status, StatusCode::OK);
    private_html(&revoked)?;
    assert!(!revoked.body.contains("<code"));
    assert!(!browser
        .0
        .contains_key(crate::web::local_totp::pending::COOKIE));
    assert_eq!(
        replay(&pool, user).await?,
        (i64::try_from(revoke_step)?, 1, None)
    );
    assert_retired(&pool, user, current).await?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_totp_factors
         WHERE end_user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(active, 0);
    assert!(!live_session_authority(&state, &pool, &old_sid, &subject).await?);
    assert!(!live_session_authority(&state, &pool, &current_sid, &subject).await?);
    assert!(live_session_authority(&state, &pool, &password_sid, &subject).await?);
    assert_eq!(browser.0.get(SESSION), Some(&password_sid));
    let retained = state
        .browser_auth
        .auth_sessions
        .try_get_async(password_sid)
        .await?
        .ok_or("unchanged password session")?;
    assert_eq!(retained, password_session);
    let after_account: (i64, i64) = sqlx::query_as(
        "SELECT organization_identity_revision,organization_reauthentication_after
         FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await?;
    assert_eq!(after_account, before_account);
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM aegaeon.audit_events WHERE target_id=$1")
            .bind(user.to_string())
            .fetch_all(&pool)
            .await?;
    for event in [
        "auth.local.totp.enrolled.v1",
        "auth.local.totp.rotated.v1",
        "auth.local.totp.revoked.v1",
    ] {
        assert!(events.iter().any(|record| record == event));
    }
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_retain_last_required_factor() -> TestResult {
    let (mut state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    browser
        .0
        .insert(SESSION.into(), ambient_session(&state, &subject).await?);
    let page = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, page).await?;
    let before = factor(&pool, user).await?;
    let budget = replay(&pool, user).await?;
    // An absent DB document must still enforce a configured runtime minimum.
    sqlx::query(
        "UPDATE aegaeon.environment_policies SET local_authentication=NULL
        WHERE environment_id=(SELECT environment_id FROM aegaeon.end_users WHERE id=$1)",
    )
    .bind(user)
    .execute(&pool)
    .await?;
    Arc::make_mut(&mut state.cfg)
        .local_auth_policy
        .minimum_profile = Some(LocalAuthProfile::PasswordPlusTotp);
    state.validate_subject_namespace().await?;
    let manage = manage_enrolled(&state, &mut browser, &subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    // Allow the real account/device throttle to expire before testing policy.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let digits = code(&seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
    let denied = browser
        .post(
            &state,
            "/auth/totp/revoke",
            vec![("csrf_token", &csrf), ("code", &digits)],
        )
        .await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(denied.body.contains("totp_retirement_denied"));
    assert_eq!(factor(&pool, user).await?, before);
    assert_eq!(replay(&pool, user).await?, budget);
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_recheck_policy_under_lock() -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    let page = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, page).await?;
    let before = factor(&pool, user).await?;
    let budget = replay(&pool, user).await?;
    let manage = manage_enrolled(&state, &mut browser, &subject).await?;
    let csrf = field(&manage.body, "csrf_token")?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let digits = code(&seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
    // The live process still accepts password-only. Hold the policy change
    // open until the retiring transaction is queued behind it.
    let mut tx = pool.begin().await?;
    let writer: i32 = sqlx::query_scalar(
        "UPDATE aegaeon.environment_policies SET local_authentication =
           jsonb_set(local_authentication,'{minimumProfile}',to_jsonb('passwordPlusTotp'::text))
         WHERE environment_id=(SELECT environment_id FROM aegaeon.end_users WHERE id=$1)
         RETURNING pg_backend_pid()",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    let blocked =
        async {
            loop {
                if sqlx::query_scalar::<_,bool>(
                "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
            ).bind(writer).fetch_one(&pool).await? { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tx.commit().await
        };
    let revoke = browser.post(
        &state,
        "/auth/totp/revoke",
        vec![("csrf_token", &csrf), ("code", &digits)],
    );
    let (denied, unlocked) = tokio::join!(
        revoke,
        tokio::time::timeout(Duration::from_secs(3), blocked)
    );
    unlocked??;
    let denied = denied?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(denied.body.contains("totp_retirement_denied"));
    assert!(!denied.body.contains("totp_invalid_code"));
    assert!(!denied.body.contains("<form"));
    assert_eq!(factor(&pool, user).await?, before);
    assert_eq!(replay(&pool, user).await?, budget);
    let bad: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.audit_events WHERE target_id=$1
          AND event_type IN ('auth.local.totp.failed.v1','auth.local.totp.revoked.v1')",
    )
    .bind(user.to_string())
    .fetch_one(&pool)
    .await?;
    assert_eq!(bad, 0);
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_retirement_depends_on_remaining_key() -> TestResult {
    let (mut state, pool, user, subject) = configured_fixture(true).await?;
    let mut browser = Browser::default();
    let page = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, page).await?;
    let before = factor(&pool, user).await?;
    let minimum = LocalAuthProfile::PasswordPlusTotp;
    Arc::make_mut(&mut state.cfg)
        .local_auth_policy
        .minimum_profile = Some(minimum);
    Arc::make_mut(state.management.local_auth_runtime_policy.as_mut().unwrap())
        .local_authentication
        .as_mut()
        .unwrap()
        .minimum_profile = Some(minimum.into());
    state.validate_subject_namespace().await?;
    let acct = crate::local_credentials::factors::AccountFactors::new(
        pool.clone(),
        state.environment_id,
        user,
    );
    acct.webauthn_handle().await?;
    for has_key in [false, true] {
        if has_key {
            let hash = aegaeon_crypto::hash::sha256_digest(
                state.runtime_authority.issuer_host().as_bytes(),
            );
            crate::web::local_webauthn::tests::insert_test_key(
                &pool,
                &acct,
                hash,
                false,
                time::OffsetDateTime::now_utc().unix_timestamp(),
            )
            .await?;
        }
        let manage = manage_enrolled(&state, &mut browser, &subject).await?;
        let csrf = field(&manage.body, "csrf_token")?;
        // Allow the real account/device throttle to expire before testing policy.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let digits = code(&seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
        let result = browser
            .post(
                &state,
                "/auth/totp/revoke",
                vec![("csrf_token", &csrf), ("code", &digits)],
            )
            .await?;
        if has_key {
            assert_eq!(result.status, StatusCode::OK);
            let retired: bool = sqlx::query_scalar(
                "SELECT revoked_at IS NOT NULL FROM aegaeon.end_user_totp_factors WHERE id=$1",
            )
            .bind(before.id)
            .fetch_one(&pool)
            .await?;
            assert!(retired);
        } else {
            assert_eq!(result.status, StatusCode::FORBIDDEN);
            assert!(result.body.contains("totp_retirement_denied"));
            assert_eq!(factor(&pool, user).await?, before);
        }
    }
    pool.close().await;
    Ok(())
}
