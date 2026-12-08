//! The authority check and the native credential write share the single runtime connection.
use super::*;

#[tokio::test]
#[ignore = "requires PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_postgres_single_connection_publication() -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let kind = GrantKind::OrganizationOffline;
    let mut state = prepare(&f, kind, 300).await?;
    state.db_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(2))
        .connect_with(state.db_pool.connect_options().as_ref().clone())
        .await?;
    if let Some(authority) = &mut state.application_authority {
        Arc::make_mut(authority).projections = state.db_pool.clone();
    }
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id);
    let policy = active_policy(&state.db_pool, state.environment_id).await?;
    state.browser_auth.auth_sessions = Arc::new(crate::web::AuthSessionStore::from_postgres(
        &policy,
        state.db_pool.clone(),
        &namespace,
    )?);
    crate::web::test_support::use_postgres_grants(&mut state, true).await?;
    let result = fixture::in_epoch(&state, Box::pin(publish(&f, &state, kind))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn publish(f: &Fixture, state: &AppState, kind: GrantKind) -> TestResult {
    let key = Ed25519SigningKey::generate()?;
    let (subject, password) = local_account(f).await?;
    let mut browser = Browser::default();
    let pushed = push(state, &key, kind, None, scopes(kind)).await?;
    let form = signin(state, &mut browser, &pushed, &subject, &password).await?;
    let approved = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&form.body)?),
                ("decision", "approve"),
                ("remember", "yes"),
            ]),
        )
        .await?;
    let code = issued_code(&approved, &state.issuer)?;
    let (status, tokens) = redeem(state, &key, &pushed, &code).await?;
    assert_eq!(status, StatusCode::OK, "redemption: {}", tokens["error"]);
    let (status, rotated) = refresh(
        state,
        &key,
        tokens["refresh_token"].as_str().ok_or("refresh root")?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "rotation: {}", rotated["error"]);
    let access = rotated["access_token"].as_str().ok_or("rotated access")?;
    let audience = crate::resource_audience::organizations(&state.issuer);
    let (status, child) = exchange(state, &key, access, &audience).await?;
    assert_eq!(status, StatusCode::OK, "exchange: {}", child["error"]);
    let id = state
        .tokens
        .store
        .try_get_bearer_meta_async(access.to_owned())
        .await?
        .and_then(|m| m.offline_dependency)
        .and_then(|d| d.approval_id)
        .ok_or("saved approval")?;
    let pending = push(state, &key, kind, Some("none"), scopes(kind)).await?;
    let unused = issued_code(
        &browser.request(state, &pending.uri, None).await?,
        &state.issuer,
    )?;
    let root = rotated["refresh_token"].as_str().ok_or("rotated root")?;
    super::lifecycle::withdraw_while_refresh_waits(f, state, &key, id, root).await?;
    let (status, denied) = redeem(state, &key, &pending, &unused).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"], "invalid_grant");
    assert!(state
        .tokens
        .issuer
        .code_store
        .try_get_code_async(unused)
        .await?
        .is_some());
    let rotated: bool = sqlx::query_scalar(
        "SELECT rotated FROM aegaeon.runtime_token_capabilities WHERE namespace=$1 AND token_digest=$2",
    )
    .bind(crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id).flow_namespace("oauth", "grant"))
    .bind(aegaeon_crypto::hash::sha256_digest(root.as_bytes()).as_slice())
    .fetch_one(&state.db_pool).await?;
    assert!(
        !rotated,
        "the refused rotation must roll back its parent update"
    );
    assert!(exchange(state, &key, access, &audience)
        .await?
        .0
        .is_client_error());
    Ok(())
}
