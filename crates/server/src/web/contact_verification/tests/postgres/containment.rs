use super::*;
use crate::organizations::notification_outbox as outbox;

pub(super) async fn account_cutoff(
    state: &AppState,
    selection: Selection,
    ring: &PrivateKeyRing,
) -> TestResult {
    let account = account(state).await?;
    let binding = binding(state, &account).await?;
    let fresh =
        FreshLocalAuthentication::verify(&state.db_pool, &account.authority, &account.password)
            .await?
            .ok_or("fresh password")?;
    let id = Uuid::new_v4();
    verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&binding),
        "containment@example.test",
        id,
    )
    .await?;
    let digest = verification::test_credential()?.digest();
    let mut tx = state.db_pool.begin().await?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let claims = outbox::claim_delivery(
        &mut tx,
        state.environment_id,
        selection,
        Uuid::new_v4(),
        outbox::ClaimRoute {
            credential_digest: &digest,
            ring,
        },
        32,
        now,
    )
    .await?;
    tx.commit().await?;
    let claim = claims
        .into_iter()
        .find(|c| c.object_id == id)
        .ok_or("new contact claim")?;
    let mut tx = state.db_pool.begin().await?;
    assert!(
        verification::admit_current(&mut tx, &claim, selection, &digest, now)
            .await
            .is_ok()
    );
    tx.rollback().await?; // No plaintext release from this preliminary admission.
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(account.sid.clone())
        .await?
        .ok_or("saved session")?;
    sqlx::query("UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1")
        .bind(account.authority.end_user_id())
        .bind(i64::try_from(session.auth_time_epoch_secs)?)
        .execute(&state.db_pool)
        .await?;
    let revision: i64 = sqlx::query_scalar(
        "SELECT organization_identity_revision FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(account.authority.end_user_id())
    .fetch_one(&state.db_pool)
    .await?;
    assert_eq!(revision, account.authority.identity_revision());
    let mut tx = state.db_pool.begin().await?;
    assert!(
        verification::admit_current(&mut tx, &claim, selection, &digest, now)
            .await
            .is_err(),
        "cutoff-only containment must prevent delivery with the unchanged factors and binding"
    );
    tx.rollback().await?;
    assert!(state
        .browser_auth
        .auth_sessions
        .try_get_async(account.sid)
        .await?
        .is_none());
    Ok(())
}

pub(super) async fn non_sql_sessions(
    state: &AppState,
    admin: &PgPool,
    namespace: &RuntimeStateNamespace,
) -> TestResult {
    let url = std::env::var("AEGAEON_TEST_REDIS_URL")?;
    for store in [
        AuthSessionStore::new_process_local_for_tests(),
        AuthSessionStore::redis_for_tests(&url, namespace)?,
    ] {
        let mut state = state.clone();
        state.browser_auth.auth_sessions = Arc::new(store);
        for cutoff in [true, false] {
            let account = account(&state).await?;
            let sessions = &state.browser_auth.auth_sessions;
            let session = sessions
                .try_get_async(account.sid.clone())
                .await?
                .ok_or("missing session")?;
            let at = i64::try_from(session.auth_time_epoch_secs)?;
            let check = || {
                verification::browser_session_policy(
                    &state.db_pool,
                    state.environment_id,
                    &state.issuer,
                    &account.authority,
                    session.acr.as_deref(),
                    at,
                )
            };
            assert!(check().await?.1);
            let owner = account.authority.end_user_id();
            let changed = if cutoff {
                sqlx::query("UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1")
                    .bind(owner).bind(at).execute(admin).await?
            } else {
                sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(), security_revision=security_revision+1, password_hash=$2 WHERE end_user_id=$1")
                    .bind(owner).bind(hash_password(&Uuid::new_v4().to_string())?).execute(admin).await?
            };
            assert_eq!(changed.rows_affected(), 1);
            assert!(sessions.try_get_async(account.sid.clone()).await?.is_some());
            assert!(!check().await?.1);
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                HeaderValue::from_str(&session_cookie(&account.sid))?,
            );
            // Deny before the PostgreSQL-only binding step, which would return 503.
            assert!(
                matches!(browser(&state, &headers).await, Err(e) if e.status() == StatusCode::BAD_REQUEST)
            );
        }
    }
    Ok(())
}
