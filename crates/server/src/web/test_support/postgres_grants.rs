use super::{AppState, TestResult};

pub(crate) async fn use_postgres_grants(state: &mut AppState, redeem: bool) -> TestResult {
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id);
    let database =
        crate::authcode::store::PostgresGrantDatabase::new(state.db_pool.clone(), &namespace);
    // Replace the fixture stores before revalidating the real database-bound permit.
    state.subject_namespace = None;
    if redeem {
        let sessions = crate::oidc::OidcSessionStore::from_postgres(60, database.clone())?;
        let policy = state.cfg.token_runtime();
        let issuer = crate::authcode::TokenIssuer::from_postgres_with_ttls(
            state.keys.access_token.clone(),
            policy.access_token_ttl_secs(),
            policy.refresh_token_ttl_secs(),
            policy.authorization_code_ttl_secs(),
            database.clone(),
        )?
        .with_oidc(state.oidc.config.as_deref().cloned())
        .with_oidc_sessions(Some(sessions.clone()))
        .with_issuer(state.issuer.to_string())
        .with_token_exchange_policy(state.cfg.token_exchange.clone())
        .with_jwt_access_tokens_enabled(policy.jwt().access_tokens_enabled());
        let tokens = issuer.token_store.clone();
        state.tokens.issuer = std::sync::Arc::new(issuer);
        let mut validator = state.tokens.validator.as_ref().clone();
        validator.replace_store_for_tests(tokens.clone());
        state.tokens.validator = std::sync::Arc::new(validator);
        state.tokens.store = std::sync::Arc::new(tokens);
        state.oidc.sessions = Some(sessions);
    } else {
        std::sync::Arc::get_mut(&mut state.tokens.issuer)
            .ok_or("test issuer must be uniquely owned")?
            .code_store = crate::authcode::AuthCodeStore::from_postgres(
            database.clone(),
            std::time::Duration::from_secs(300),
        )?;
    }
    let par = std::sync::Arc::new(crate::par::ParStore::from_postgres(90, database.clone())?);
    let metrics = aegaeon_observability::metrics::OAuthMetrics::new(&prometheus::Registry::new())?;
    state.protocol.par_endpoint = std::sync::Arc::new(crate::par::ParEndpoint::new(
        std::sync::Arc::new(crate::metrics_integration::MetricsIntegration::new(
            std::sync::Arc::new(metrics),
        )),
        par.clone(),
    ));
    state.protocol.par_store = par;
    state.protocol.request_object_jti_store = std::sync::Arc::new(
        crate::request_object_store::RequestObjectJtiStore::from_postgres(300, database)?,
    );
    state.validate_subject_namespace().await?;
    Ok(())
}
