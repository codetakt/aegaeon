//! Actual browser approval, PostgreSQL device state and atomic token publication.
use super::super::{postgres::PostgresAuthSessions, *};
use super::local_authority::publish;
use crate::authcode::{
    store::{PostgresGrantDatabase, TokenStore},
    types::{AccessToken, BearerTokenMeta, BearerTokenMetaInput},
};
use crate::device_authz::{
    CsrfTokenStore, DeviceAuthorizationResponse, DeviceCodeStore, DevicePollResult,
};
use crate::local_credentials::{authenticate_local_user, hash_password};
use crate::web::{
    self,
    test_support::{sample_registered_client, setup_test_environment, test_app_state, TestResult},
    AppState,
};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    response::Response,
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tower::ServiceExt;
use uuid::Uuid;
use zeroize::Zeroizing;
const SUBJECT: &str = "device-local-user";
const CLIENT: &str = "device-local-client";

async fn post(
    state: &AppState,
    path: &str,
    fields: &[(&str, &str)],
    cookie: Option<String>,
) -> TestResult<Response> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let mut request = request.body(Body::from(body))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 43126))));
    Ok(web::router::build_router(state.clone())
        .oneshot(request)
        .await?)
}
async fn create(state: &AppState) -> TestResult<DeviceAuthorizationResponse> {
    state
        .device
        .code_store
        .try_create_with_resource_async(
            CLIENT.into(),
            Some("read".into()),
            None,
            None,
            format!("{}/device", state.issuer),
        )
        .await
        .ok_or_else(|| "device creation failed".into())
}
async fn approve(
    state: &AppState,
    sid: &str,
    code: &DeviceAuthorizationResponse,
) -> TestResult<StatusCode> {
    let csrf = state.device.csrf_store.clone().try_generate_async().await?;
    Ok(post(
        state,
        "/device/approve",
        &[
            ("csrf_token", &csrf),
            ("user_code", &code.user_code),
            ("confirm_device", "yes"),
        ],
        Some(format!(
            "{}={sid}; aegaeon_device_csrf={csrf}",
            web::AUTH_SESSION_COOKIE_NAME
        )),
    )
    .await?
    .status())
}
async fn poll(
    state: &AppState,
    code: &DeviceAuthorizationResponse,
) -> TestResult<(StatusCode, Value)> {
    let response = post(
        state,
        "/token",
        &[
            ("grant_type", web::DEVICE_CODE_GRANT_TYPE),
            ("client_id", CLIENT),
            ("device_code", &code.device_code),
        ],
        None,
    )
    .await?;
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    Ok((
        status,
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?,
    ))
}
fn output(
    local: crate::local_credentials::LocalCredentialAuthority,
) -> (AccessToken, BearerTokenMeta) {
    let now = SystemTime::now();
    let access = AccessToken {
        refresh_grant: None,
        exchange_root: None,
        client_credentials_digest: None,
        token: Uuid::new_v4().to_string(),
        token_type: "Bearer".into(),
        client_id: CLIENT.into(),
        user_id: SUBJECT.into(),
        scope: Some("read".into()),
        expires_in: 300,
        created_at: now,
        cnf: None,
    };
    let mut meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id: access.token.clone(),
        client_id: CLIENT.into(),
        user_id: SUBJECT.into(),
        granted_scopes: vec!["read".into()],
        audience: CLIENT.into(),
        sender_binding: None,
        authorization_details: None,
        auth_time_epoch_secs: Some(1_700_000_000),
        acr: None,
        issued_at: now,
        expires_at: now + Duration::from_secs(300),
        refresh_parent: None,
    });
    meta.local_authentication = Some(local);
    (access, meta)
}

#[tokio::test]
#[ignore = "requires current PostgreSQL schema and restricted runtime role"]
async fn pg_local_device_approval_and_publication_reject_reset() -> TestResult {
    // Reset transaction, blocked publisher and independent lock observer.
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .connect(&std::env::var("AEGAEON_DATABASE_URL")?)
        .await?;
    let result=async {
        let env=setup_test_environment(&pool).await?;
        let user=Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')")
            .bind(user).bind(env.environment_id).bind(SUBJECT).execute(&pool).await?;
        let password=Zeroizing::new(Uuid::new_v4().to_string());
        let hash=Zeroizing::new(hash_password(&password)?);
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
            .bind(user).bind(hash.as_str()).execute(&pool).await?;
        let authority=authenticate_local_user(&pool,&env.issuer_url,SUBJECT,&password).await?.ok_or("password refused")?.authority;
        let namespace=crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id);
        let database=PostgresGrantDatabase::new(pool.clone(),&namespace);
        let mut client=sample_registered_client(CLIENT);client.allowed_grant_types=vec![web::DEVICE_CODE_GRANT_TYPE.into()];client.allowed_scopes=vec!["read".into()];
        sqlx::query("UPDATE aegaeon.oauth_profiles SET allowed_grant_types=$1 WHERE environment_id=$2")
            .bind(vec![web::DEVICE_CODE_GRANT_TYPE]).bind(env.environment_id).execute(&pool).await?;
        crate::dcr_persistence::create_dynamic_registration(&pool, &env.issuer_host, &client,
            &[], &Uuid::new_v4().to_string(), "local-device-credential-test").await?;
        web::test_support::seed_oidc_configuration(&pool, &env, crate::management::types::PolicyDocument {
            allowed_grant_types: vec![web::DEVICE_CODE_GRANT_TYPE.into()],
            sender_constraint: crate::management::types::PolicySenderConstraint::None,
            ..Default::default()
        }, "local-device-credential-test").await?;
        let mut state=test_app_state(pool.clone(),&env).await?;
        Arc::make_mut(&mut state.cfg).enable_device_authz=true;
        state.subject_namespace=None;
        state.device.code_store=Arc::new(DeviceCodeStore::from_postgres(database.clone(),60,5)?.with_poll_interval_for_tests(0));
        state.device.csrf_store=Arc::new(CsrfTokenStore::from_postgres(pool.clone(),&namespace,"device"));
        state.browser_auth.auth_sessions=Arc::new(AuthSessionStore { backend:AuthSessionBackend::Postgres(
            PostgresAuthSessions::new(pool.clone(),namespace.flow_namespace("browser","session"),aegaeon_crypto::rand::random_array())),ttl_secs:300,max_sessions:16 });
        let store=TokenStore::from_postgres(database);
        Arc::get_mut(&mut state.tokens.issuer).ok_or("test issuer shared")?.token_store=store.clone();
        let mut validator=state.tokens.validator.as_ref().clone();validator.replace_store_for_tests(store.clone());
        state.tokens.validator=Arc::new(validator);state.tokens.store=Arc::new(store);
        assert!(state.clients.try_register(client)?);
        state.validate_subject_namespace().await?;
        let sid=publish(&state.browser_auth.auth_sessions,SUBJECT,authority.clone()).await?;
        let direct = create(&state).await?;
        let when = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
        assert!(!state.device.code_store.try_approve_session_async(
            direct.user_code.clone(), SUBJECT.into(), Some(authority.clone()),
            Some(when), None, Some(vec!["otp".into()])).await?);
        assert!(state.device.code_store.try_approve_session_async(
            direct.user_code, SUBJECT.into(), Some(authority.clone()), Some(when), None, None).await?);
        let DevicePollResult::Approved { authentication, .. } = state.device.code_store
            .try_poll_async(direct.device_code, CLIENT.into(), None, None).await? else {
            return Err("public approval was not available".into());
        };
        assert_eq!(authentication.auth_time_epoch_secs,Some(when));
        assert_eq!(authentication.amr,Some(authority.amr_strings()));
        let live=create(&state).await?;
        let mut changed = state.clone();
        let policy = &mut Arc::make_mut(&mut changed.cfg).local_auth_policy;
        policy.password_only.acr = Some("urn:test:pwd".into());
        policy.password_plus_totp.enabled = true;
        policy.password_plus_totp.acr = Some("urn:test:totp".into());
        assert!(policy.validate(&["urn:test:pwd".into(),"urn:test:totp".into()]).is_ok());
        assert!(!state.device.code_store.try_approve_with_policy_async(
            live.user_code.clone(), SUBJECT.into(), Some(authority.clone()),
            crate::device_authz::DeviceAuthentication {
                auth_time_epoch_secs:Some(1_700_000_000), acr:Some("urn:test:totp".into()), amr:None,
            },Some(policy)).await?);
        // Pin each configuration generation. An invalid namespace would
        // reject before the approval transaction and mask policy regressions.
        changed.device.rate_limiter = Arc::new(crate::device_authz::VerificationRateLimiter::new_process_local_for_tests());
        changed.validate_subject_namespace().await?;
        assert_eq!(approve(&changed,&sid,&live).await?,StatusCode::BAD_REQUEST);
        Arc::make_mut(&mut changed.cfg).local_auth_policy.password_only =
            aegaeon_pure::local_auth::policy::ProfileConfig::disabled();
        changed.validate_subject_namespace().await?;
        assert_eq!(approve(&changed,&sid,&live).await?,StatusCode::BAD_REQUEST);
        // Rejected approvals leave the original challenge pending.
        assert_eq!(approve(&state,&sid,&live).await?,StatusCode::OK);
        let (status,body)=poll(&state,&live).await?;assert_eq!(status,StatusCode::OK,"{body}");
        let token=body["access_token"].as_str().ok_or("token missing")?.to_owned();
        assert_eq!(state.tokens.store.try_get_bearer_meta_async(token.clone()).await?.ok_or("meta missing")?.local_authentication,Some(authority.clone()));

        let legacy=create(&state).await?;assert_eq!(approve(&state,&sid,&legacy).await?,StatusCode::OK);
        sqlx::query("UPDATE aegaeon.runtime_device_codes SET approval_authentication=NULL WHERE device_digest=$1")
            .bind(aegaeon_crypto::hash::sha256_digest(legacy.device_code.as_bytes()).as_slice()).execute(&pool).await?;
        let (status,body)=poll(&state,&legacy).await?;assert_eq!(status,StatusCode::BAD_REQUEST);assert_eq!(body["error"],"invalid_grant");

        let delayed=create(&state).await?;assert_eq!(approve(&state,&sid,&delayed).await?,StatusCode::OK);
        let (observed,commit)=state.device.code_store.prepare_token_grant_async(delayed.device_code.clone(),CLIENT.into(),None,None,
            state.tokens.issuer.device_access_token_audience_policy()).await?;
        assert!(matches!(observed,DevicePollResult::Approved{..}));let commit=commit.ok_or("commit missing")?;
        let (access,mut stripped)=output(authority.clone());stripped.local_authentication=None;
        assert!(state.tokens.store.store_device_grant_async(access,stripped,Some(commit.clone())).await.is_err());
        let pending=create(&state).await?;
        assert!(DeviceCodeStore::new_process_local_for_tests().try_approve_async(pending.user_code.clone(),SUBJECT.into(),Some(authority.clone())).await.is_err());

        let replacement=Zeroizing::new(Uuid::new_v4().to_string());let replacement_hash=Zeroizing::new(hash_password(&replacement)?);
        let mut reset=pool.begin().await?;
        sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1")
            .bind(user).bind(replacement_hash.as_str()).execute(&mut *reset).await?;
        let (access,meta)=output(authority.clone());let candidate_token=access.token.clone();let tokens=state.tokens.store.clone();
        let mut jobs=tokio::task::JoinSet::new();jobs.spawn(async move {tokens.store_device_grant_async(access,meta,Some(commit)).await});
        tokio::time::timeout(Duration::from_secs(3),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user AND wait_event_type='Lock' AND query LIKE '%FROM aegaeon.end_user_password_credentials pc%' AND query LIKE '%FOR SHARE%')").fetch_one(&pool).await?;
                if waiting{return Ok::<_,sqlx::Error>(());}
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await??;
        reset.commit().await?;
        assert!(tokio::time::timeout(Duration::from_secs(5),jobs.join_next()).await?.ok_or("publisher missing")??.is_err());
        assert!(state.tokens.store.try_verify_access_token_async(candidate_token).await?.is_none());
        assert!(state.tokens.store.try_verify_access_token_async(token).await?.is_none());
        let (status,body)=poll(&state,&delayed).await?;assert_eq!(status,StatusCode::BAD_REQUEST);assert_eq!(body["error"],"invalid_grant");
        assert_eq!(approve(&state,&sid,&pending).await?,StatusCode::UNAUTHORIZED);
        assert!(!state.device.code_store.try_approve_async(pending.user_code.clone(),SUBJECT.into(),Some(authority)).await?);
        let current=authenticate_local_user(&pool,&env.issuer_url,SUBJECT,&replacement).await?.ok_or("new password refused")?.authority;
        let current_sid=publish(&state.browser_auth.auth_sessions,SUBJECT,current).await?;
        assert_eq!(approve(&state,&current_sid,&pending).await?,StatusCode::OK);
        let (status,body)=poll(&state,&pending).await?;assert_eq!(status,StatusCode::OK,"{body}");
        Ok(())
    }.await;
    pool.close().await;
    result
}
