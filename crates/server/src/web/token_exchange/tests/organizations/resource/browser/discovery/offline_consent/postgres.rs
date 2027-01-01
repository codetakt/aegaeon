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
    let dependency = state
        .tokens
        .store
        .try_get_bearer_meta_async(access.to_owned())
        .await?
        .and_then(|m| m.offline_dependency)
        .ok_or("offline dependency")?;
    let id = dependency.approval_id.ok_or("saved approval")?;
    let pending = push(state, &key, kind, Some("none"), scopes(kind)).await?;
    let unused = issued_code(
        &browser.request(state, &pending.uri, None).await?,
        &state.issuer,
    )?;
    let root = rotated["refresh_token"].as_str().ok_or("rotated root")?;
    Box::pin(reject_disabled_profile(
        state,
        &key,
        &pending,
        &unused,
        root,
        &dependency,
    ))
    .await?;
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

// Model a previously enabled profile with live factors. The web session still
// satisfies the password policy, so only the native approval check can reject it.
async fn reject_disabled_profile(
    state: &AppState,
    key: &Ed25519KeyData,
    pending: &Pushed,
    code: &str,
    root: &str,
    dependency: &crate::offline_consent::Dependency,
) -> TestResult {
    use crate::local_credentials::{
        LocalCredentialAuthority, LocalFactorKind, VerifiedLocalFactor,
    };
    use aegaeon_pure::local_auth::policy::{AmrValue, LocalAuthProfile, ProfileConfig};
    let crate::offline_consent::Origin::Local(local) = &dependency.origin else {
        return Err("local dependency required".into());
    };
    let (password, Some(revision)) = local.password_factor().ok_or("password")? else {
        return Err("v2 password required".into());
    };
    let env = state.environment_id;
    let owner = local.end_user_id();
    let totp = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO aegaeon.end_user_totp_replay_state(environment_id,end_user_id) VALUES ($1,$2)",
    )
    .bind(env)
    .bind(owner)
    .execute(&state.db_pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_totp_factors(environment_id,end_user_id,id,envelope_version,wrapping_key_id,encrypted_seed) VALUES ($1,$2,$3,1,gen_random_uuid(),$4)")
        .bind(env).bind(owner).bind(totp).bind(aegaeon_crypto::rand::random_array::<64>().as_slice())
        .execute(&state.db_pool).await?;
    let combined = LocalCredentialAuthority::new_v2(
        local.issuer().to_owned(),
        env,
        owner,
        local.subject().to_owned(),
        local.identity_revision(),
        LocalAuthProfile::PasswordPlusTotp,
        vec![AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        vec![
            VerifiedLocalFactor {
                kind: LocalFactorKind::Password,
                factor_id: password,
                security_revision: revision,
            },
            VerifiedLocalFactor {
                kind: LocalFactorKind::Totp,
                factor_id: totp,
                security_revision: 1,
            },
        ],
    )?;
    let admin = crate::web::test_support::test_admin_pool(&state.db_pool).await?;
    let approval = dependency.approval_id.ok_or("approval")?;
    let update = "UPDATE aegaeon.remembered_consents SET local_authentication=$2 WHERE id=$1";
    let original: Value = sqlx::query_scalar(
        "SELECT local_authentication FROM aegaeon.remembered_consents WHERE id=$1",
    )
    .bind(approval)
    .fetch_one(&admin)
    .await?;
    let mut saved = serde_json::to_value(&combined)?;
    saved["local_acr"] = serde_json::json!("urn:test:otp");
    assert_eq!(
        sqlx::query(update)
            .bind(approval)
            .bind(saved)
            .execute(&admin)
            .await?
            .rows_affected(),
        1
    );
    let mut enabled = state.cfg.effective_local_auth_policy();
    enabled.password_only.acr = Some("urn:test:pwd".into());
    enabled.password_plus_totp = ProfileConfig::enabled_with_acr("urn:test:otp");
    assert!(enabled
        .validate(&["urn:test:pwd".into(), "urn:test:otp".into()])
        .is_ok());
    let mut tx = state.db_pool.begin().await?;
    let client = &dependency.client_id;
    let subject = &dependency.subject;
    let mut stronger = dependency.clone();
    stronger.origin = crate::offline_consent::Origin::Local(Box::new(combined));
    for stale_acr in [None, enabled.password_only.acr.clone()] {
        stronger.local_acr = stale_acr;
        assert!(
            !stronger
                .live_with_policy(&mut tx, env, client, subject, &enabled)
                .await?
        );
    }
    stronger
        .local_acr
        .clone_from(&enabled.password_plus_totp.acr);
    assert!(
        stronger
            .live_with_policy(&mut tx, env, client, subject, &enabled)
            .await?
    );
    assert!(
        !stronger
            .live_for_native_publication(&mut tx, env, client, subject, None)
            .await?
    );
    tx.rollback().await?;
    for (status, response) in [
        redeem(state, key, pending, code).await?,
        refresh(state, key, root).await?,
    ] {
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(response["error"], "invalid_grant");
    }
    assert!(state
        .tokens
        .issuer
        .code_store
        .try_get_code_async(code.to_owned())
        .await?
        .is_some());
    assert!(
        !state
            .tokens
            .store
            .try_is_refresh_revoked_async(root.to_owned())
            .await?
    );
    assert_eq!(
        sqlx::query(update)
            .bind(approval)
            .bind(original)
            .execute(&admin)
            .await?
            .rows_affected(),
        1
    );
    admin.close().await;
    Ok(())
}
