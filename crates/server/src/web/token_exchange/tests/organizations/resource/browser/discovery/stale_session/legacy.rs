//! Exercise a pre-origin browser cookie against the production PostgreSQL reader.
use super::*;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_organizations_legacy_cookie_restarts_signed_par() -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let mut state = configured_discovery(&f).await?;
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id);
    state.browser_auth.auth_sessions = Arc::new(crate::web::AuthSessionStore::from_postgres(
        &crate::management::types::PolicyDocument::default(),
        state.db_pool.clone(),
        &namespace,
    )?);
    request_objects::shared_request_stores(&mut state).await?;
    request_objects::register_request_key(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(legacy_cookie(&f, &state, &namespace))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn legacy_cookie(
    f: &Fixture,
    state: &AppState,
    namespace: &crate::config::RuntimeStateNamespace,
) -> TestResult {
    let subject = format!("organization-user-{}", f.users[1]);
    let password = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash) VALUES($1,$2)")
            .bind(f.users[1]).bind(crate::local_credentials::hash_password(&password)?)
            .execute(&f.pool).await?;
    let old = session(state, subject.clone()).await?;
    let cutoff = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
    set_cutoff(f, cutoff).await?;
    let digest = aegaeon_crypto::hash::sha256_digest(old.as_bytes());
    let changed = sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET payload=(payload::jsonb - 'origin')::text WHERE namespace=$1 AND token_digest=$2")
            .bind(namespace.flow_namespace("browser", "session"))
            .bind(digest.as_slice()).execute(&f.pool).await?;
    assert_eq!(changed.rows_affected(), 1);
    assert!(state
        .browser_auth
        .auth_sessions
        .try_get_async(old.clone())
        .await?
        .is_none());

    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let mut browser = Browser::default();
    browser
        .cookies
        .insert("aegaeon_auth_session".into(), old.clone());
    let silent = authorize(state, &key)?.replace("prompt=consent", "prompt=none");
    let page = browser.clone().request(state, &silent, None).await?;
    assert!(
        page.body.contains("login_required")
            || page
                .location
                .as_deref()
                .is_some_and(|url| url.contains("login_required")),
        "status={}, body={}",
        page.status,
        page.body
    );

    while i64::try_from(crate::util::now_unix_epoch_secs()?)? <= cutoff {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let initial = signed_selection(state, &key).await?;
    let page = browser.request(state, &initial, None).await?;
    assert_eq!(page.status, StatusCode::FOUND, "{}", page.body);
    let resume = sign_in(
        &mut browser,
        state,
        &page.location.ok_or("sign-in redirect")?,
        &subject,
        &password,
    )
    .await?;
    let new = browser
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("new session cookie")?;
    assert_ne!(new, &old);
    assert!(state
        .browser_auth
        .auth_sessions
        .try_get_async(old)
        .await?
        .is_none());
    finish_selection(&mut browser, state, &key, &resume, &initial).await
}
