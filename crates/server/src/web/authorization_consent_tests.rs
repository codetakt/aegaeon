//! Consent acquisition tests use real `PostgreSQL` and the public HTTP routes.
mod admission;
mod availability;
mod browser_continuation;
pub(in crate::web) mod reauthentication;
mod repeated_values;
mod repetition;
pub(in crate::web) mod request_objects;
mod retention;
mod snapshot;
use super::test_support::{
    cleanup_test_environment, finish_test, reload_authorization_runtime, sample_registered_client,
    seed_oidc_configuration, setup_test_environment, test_app_state, test_pg_pool,
    update_test_policy, TestEnvironment, TestResult,
};
use super::{AppState, AuthSessionTimes};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    Extension,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;
use sqlx::PgPool;
use std::{net::SocketAddr, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;

const CLIENT: &str = "consent-client";
const CLIENT_SECRET: &str = "consent-client-test-secret";
const SCOPE: &str = "openid profile email offline_access";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

pub(in crate::web) async fn fixture(
    pool: &PgPool,
    env: &TestEnvironment,
) -> TestResult<(AppState, String)> {
    fixture_with_auth_method(pool, env, "none").await
}

async fn fixture_with_auth_method(
    pool: &PgPool,
    env: &TestEnvironment,
    auth_method: &str,
) -> TestResult<(AppState, String)> {
    let mut client = sample_registered_client(CLIENT);
    client.token_endpoint_auth_method = auth_method.to_string();
    if auth_method == "client_secret_basic" {
        client.client_secret = Some(CLIENT_SECRET.into());
    }
    client.allowed_scopes = SCOPE.split(' ').map(str::to_string).collect();
    client.allowed_grant_types.push("refresh_token".to_string());
    let signing_key = crate::oidc::OidcSigningKey::from_rsa_pem(
        "consent-test".into(),
        include_str!("../../tests/fixtures/rsa2048-private.pk8.pem"),
    )?;
    client.inline_jwks = Some(
        crate::client_registry::RegisteredClientJwks::from_value(
            serde_json::to_value(signing_key.jwks())?,
            false,
        )
        .map_err(std::io::Error::other)?,
    );

    crate::dcr_persistence::create_dynamic_registration(
        pool,
        &env.issuer_host,
        &client,
        &["code".to_string()],
        "consent-test-registration",
        "consent-test",
    )
    .await?;
    sqlx::query(
        "UPDATE aegaeon.oauth_profiles SET allowed_grant_types = $1, token_endpoint_auth_methods_allowed = $2 WHERE environment_id = $3",
    )
    .bind(vec!["authorization_code", "refresh_token"])
    .bind(vec![auth_method])
    .bind(env.environment_id)
    .execute(pool)
    .await?;
    let policy = crate::management::types::PolicyDocument {
        sender_constraint: crate::management::types::PolicySenderConstraint::None,
        strict_authorize_redirect: false,
        // RFC 9126 permits a public PKCE client registered with method `none`.
        require_client_auth_par: false,
        private_key_jwt_enabled: auth_method == "private_key_jwt",
        oidc_enabled: true,
        oidc_require_nonce: true,
        id_token_time_to_live_seconds: 300,
        ..crate::management::types::PolicyDocument::default()
    };
    seed_oidc_configuration(pool, env, policy, "consent-test").await?;
    let mut state = test_app_state(pool.clone(), env).await?;
    state
        .protocol
        .par_endpoint
        .register_client(crate::par::Client {
            client_id: CLIENT.to_string(),
            client_secret: None,
            token_endpoint_auth_method: "none".to_string(),
            redirect_uris: client.redirect_uris.clone(),
            allowed_scopes: client.allowed_scopes.clone(),
        });
    let oidc = state
        .oidc
        .config
        .as_deref()
        .ok_or("OIDC config missing")?
        .clone();
    state.keys.access_token = Arc::new(crate::kms::InMemoryPublicJwtKeyManager::new()?);
    state.tokens.issuer = Arc::new(
        crate::authcode::TokenIssuer::with_stores(
            state.keys.access_token.clone(),
            crate::authcode::AuthCodeStore::new_process_local_for_tests(),
            state.tokens.store.as_ref().clone(),
        )
        .with_issuer(env.issuer_url.clone())
        .with_jwt_access_tokens_enabled(true)
        .with_oidc(Some(oidc)),
    );
    let sid = state
        .browser_auth
        .auth_sessions
        .create(
            "consent-user",
            AuthSessionTimes::local(crate::util::now_unix_epoch_secs()?),
            None,
            None,
            None,
        )
        .ok_or("session creation failed")?;
    state.validate_subject_namespace().await?;
    Ok((state, sid))
}

async fn send(
    state: &AppState,
    sid: &str,
    uri: &str,
    form: Option<Vec<(&str, &str)>>,
    origin: Option<&str>,
) -> TestResult<(StatusCode, String)> {
    let mut request = if form.is_some() {
        Request::post(uri)
    } else {
        Request::get(uri)
    };
    request = request.header(header::COOKIE, format!("aegaeon_auth_session={sid}"));
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    let body = if let Some(form) = form {
        request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        serde_urlencoded::to_string(form)?
    } else {
        String::new()
    };
    let app = super::router::build_router(state.clone()).layer(Extension(ConnectInfo(
        SocketAddr::from(([127, 0, 0, 1], 12345)),
    )));
    let response = app.oneshot(request.body(Body::from(body))?).await?;
    let status = response.status();
    if status != StatusCode::NOT_FOUND {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        assert_eq!(response.headers()[header::RETRY_AFTER], "60");
    }
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let referrer_policy = response.headers().get(header::REFERRER_POLICY).cloned();
    if is_html {
        assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()?
            .contains("frame-ancestors 'none'"));
    }
    let body = String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
    if is_html {
        let expected = if body.contains("<form method=\"post\" action=\"/auth/consent\">") {
            "same-origin"
        } else {
            "no-referrer"
        };
        assert_eq!(
            referrer_policy.as_ref().ok_or("missing referrer policy")?,
            expected
        );
    }
    Ok((status, body))
}

pub(in crate::web) fn authorize_uri(state: &AppState, prompt: Option<&str>) -> TestResult<String> {
    let nonce = Uuid::new_v4().to_string();
    let mut pairs = vec![
        ("client_id", CLIENT),
        ("response_type", "code"),
        ("scope", SCOPE),
        ("redirect_uri", "https://client.example.com/callback"),
        ("iss", state.issuer.as_str()),
        ("state", nonce.as_str()),
        ("nonce", nonce.as_str()),
        (
            "code_challenge",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        ),
        ("code_challenge_method", "S256"),
    ];
    if let Some(prompt) = prompt {
        pairs.push(("prompt", prompt));
    }
    Ok(format!(
        "/authorize?{}",
        serde_urlencoded::to_string(pairs)?
    ))
}

fn transaction(html: &str) -> TestResult<&str> {
    html.split("name=\"transaction\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .ok_or("expected a consent form, not an issued code".into())
}

pub(in crate::web) fn continuation_destination(html: &str) -> TestResult<String> {
    let target = html
        .split("id=\"aegaeon-continuation\" href=\"")
        .nth(1)
        .and_then(|value| value.split('"').next())
        .ok_or("expected a continuation anchor")?;
    Ok(target
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&"))
}

async fn redeem(state: &AppState, sid: &str, body: &str) -> TestResult<Value> {
    let value: Value = serde_json::from_str(body)?;
    let code = value["code"].as_str().ok_or("authorization code missing")?;
    let (status, body) = send(
        state,
        sid,
        "/token",
        Some(vec![
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT),
            ("code", code),
            ("redirect_uri", "https://client.example.com/callback"),
            ("code_verifier", VERIFIER),
        ]),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(serde_json::from_str(&body)?)
}

async fn without_prompt(state: &AppState, sid: &str) -> TestResult {
    let (status, body) = send(state, sid, &authorize_uri(state, None)?, None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = redeem(state, sid, &body).await?;
    assert!(
        token.get("refresh_token").is_none(),
        "scope alone must not authorize offline access"
    );
    assert!(!token["scope"]
        .as_str()
        .ok_or("scope missing")?
        .split(' ')
        .any(|s| s == "offline_access"));
    Ok(())
}

async fn silent_conflict(state: &AppState, sid: &str) -> TestResult {
    let (_, body) = send(
        state,
        sid,
        &authorize_uri(state, Some("none consent"))?,
        None,
        None,
    )
    .await?;
    let value: Value = serde_json::from_str(&body)?;
    assert_eq!(value["error"], "invalid_request");
    Ok(())
}

async fn concurrent_decisions(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    let (a, b) = tokio::join!(
        send(
            state,
            sid,
            "/auth/consent",
            Some(fields()),
            Some(state.issuer.as_str())
        ),
        send(
            state,
            sid,
            "/auth/consent",
            Some(fields()),
            Some(state.issuer.as_str())
        )
    );
    let results = [a?, b?];
    assert_eq!(
        results.iter().filter(|(s, _)| *s == StatusCode::OK).count(),
        1
    );
    assert_eq!(
        results.iter().filter(|(s, _)| s.is_client_error()).count(),
        1
    );
    let winner = results
        .iter()
        .find(|(s, _)| *s == StatusCode::OK)
        .ok_or("no successful approval")?;
    assert!(redeem(state, sid, &winner.1).await?["refresh_token"].is_string());
    Ok(())
}

async fn changed_request(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    sqlx::query("UPDATE aegaeon.authorization_consents SET authorize_uri = authorize_uri || '&resource=https%3A%2F%2Fapi.example.com%2Fchanged' WHERE environment_id=$1")
        .bind(state.environment_id).execute(&state.db_pool).await?;
    let (status, _) = send(
        state,
        sid,
        "/auth/consent",
        Some(fields()),
        Some(state.issuer.as_str()),
    )
    .await?;
    assert!(status.is_client_error());
    Ok(())
}

async fn changed_policy(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    let mut client = sample_registered_client(CLIENT);
    client.allowed_scopes = vec!["openid".to_string()];
    sqlx::query("UPDATE aegaeon.clients SET allowed_scopes=$1 WHERE environment_id=$2 AND client_identifier=$3")
        .bind(&client.allowed_scopes).bind(state.environment_id).bind(CLIENT).execute(&state.db_pool).await?;
    assert!(state.clients.try_update(client)?);
    let (_, body) = send(
        state,
        sid,
        "/auth/consent",
        Some(fields()),
        Some(state.issuer.as_str()),
    )
    .await?;
    assert_eq!(
        serde_json::from_str::<Value>(&body)?["error"],
        "invalid_scope"
    );
    Ok(())
}

async fn storage_failure(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    let mut unavailable = state.clone();
    unavailable.db_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy_with(state.db_pool.connect_options().as_ref().clone());
    assert!(unavailable.require_subject_namespace().is_err());
    // Validate this independent owned pool before injecting its storage failure.
    unavailable.validate_subject_namespace().await?;
    unavailable.db_pool.close().await;
    assert!(unavailable.require_subject_namespace().is_ok());
    // Inject failure at the consent handler: the outer runtime-authority
    // middleware has its own database check and would stop the request first.
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("aegaeon_auth_session={sid}").parse()?,
    );
    headers.insert(header::ORIGIN, state.issuer.parse()?);
    let response = super::authorize_endpoint::consent_submit(
        axum::extract::State(unavailable),
        headers,
        Ok(axum::extract::Form(
            fields()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    // The healthy pool still permits the original pending transaction.
    Ok(())
}

async fn invalid_binding(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    for (cookie, origin) in [
        (sid, Some("https://attacker.invalid")),
        ("wrong-session", Some(state.issuer.as_str())),
        (sid, None),
    ] {
        let (status, body) = send(state, cookie, "/auth/consent", Some(fields()), origin).await?;
        assert!(status.is_client_error());
        let error: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(error["error"], "invalid_request");
        assert_eq!(
            error["error_description"],
            "consent request could not be validated; restart authorization"
        );
    }
    let (status, _) = send(
        state,
        sid,
        "/auth/consent",
        Some(vec![
            ("transaction", token),
            ("transaction", token),
            ("decision", "approve"),
        ]),
        Some(state.issuer.as_str()),
    )
    .await?;
    assert!(status.is_client_error());
    Ok(())
}

async fn expired_transaction(state: &AppState, sid: &str, token: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    sqlx::query("UPDATE aegaeon.authorization_consents SET expires_at = now() - interval '1 second' WHERE environment_id = $1")
        .bind(state.environment_id).execute(&state.db_pool).await?;
    let (status, _) = send(
        state,
        sid,
        "/auth/consent",
        Some(fields()),
        Some(state.issuer.as_str()),
    )
    .await?;
    assert!(status.is_client_error());
    Ok(())
}

async fn complete_decision(state: &AppState, sid: &str, token: &str, mode: &str) -> TestResult {
    let fields = || vec![("transaction", token), ("decision", "approve")];
    let decision = if mode == "deny" { "deny" } else { "approve" };
    let (_, body) = send(
        state,
        sid,
        "/auth/consent",
        Some(vec![("transaction", token), ("decision", decision)]),
        Some(state.issuer.as_str()),
    )
    .await?;
    if mode == "deny" {
        assert_eq!(
            serde_json::from_str::<Value>(&body)?["error"],
            "access_denied"
        );
    } else {
        let response = redeem(state, sid, &body).await?;
        let refresh = response["refresh_token"]
            .as_str()
            .ok_or("approved offline grant needs refresh token")?;
        let (status, body) = send(
            state,
            sid,
            "/token",
            Some(vec![
                ("grant_type", "refresh_token"),
                ("client_id", CLIENT),
                ("refresh_token", refresh),
            ]),
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let value: Value = serde_json::from_str(&body)?;
        assert_eq!(value["scope"], SCOPE);
        for token in [&response, &value] {
            let jwt = token["access_token"]
                .as_str()
                .ok_or("access token missing")?;
            let claims: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).ok_or("JWT payload missing")?)?,
            )?;
            let expected = if mode == "resource" {
                "https://api.example.com/orders".to_string()
            } else {
                format!("{}/userinfo", state.issuer)
            };
            assert_eq!(claims["aud"], expected);
        }
    }
    let (status, _) = send(
        state,
        sid,
        "/auth/consent",
        Some(fields()),
        Some(state.issuer.as_str()),
    )
    .await?;
    assert!(
        status.is_client_error(),
        "decision replay must not issue a second code"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.authorization_consents WHERE environment_id = $1 AND decision = $2")
        .bind(state.environment_id).bind(decision).fetch_one(&state.db_pool).await?;
    assert_eq!(count, 1);
    Ok(())
}

async fn scenario(state: &AppState, sid: &str, mode: &str) -> TestResult {
    match mode {
        "no-prompt" => return without_prompt(state, sid).await,
        "silent-conflict" => return silent_conflict(state, sid).await,
        mode if mode.starts_with("par-") => return pushed_request(state, sid, mode).await,
        _ => {}
    }
    let mut uri = authorize_uri(state, Some("consent"))?;
    if mode == "resource" {
        uri.push_str("&resource=https%3A%2F%2Fapi.example.com%2Forders");
    }
    let (status, html) = send(state, sid, &uri, None, None).await?;
    assert_eq!(status, StatusCode::OK, "{html}");
    let token = transaction(&html)?;
    assert!(html.contains("offline_access"));
    match mode {
        "concurrent" => return concurrent_decisions(state, sid, token).await,
        "changed-request" => return changed_request(state, sid, token).await,
        "changed-policy" => return changed_policy(state, sid, token).await,
        "expired" => return expired_transaction(state, sid, token).await,
        "storage-failure" => storage_failure(state, sid, token).await?,
        "binding" => invalid_binding(state, sid, token).await?,
        _ => {}
    }
    complete_decision(state, sid, token, mode).await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn discovery_does_not_advertise_unguarded_application_extensions() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL is required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let (mut state, _sid) = fixture(&pool, &env).await?;
        for enabled in [false, true] {
            state.application_authority = enabled.then(|| {
                std::sync::Arc::new(crate::application_authorization::Authority {
                    projections: pool.clone(),
                    memberships: None,
                })
            });
            let app = super::router::build_router(state.clone()).layer(Extension(ConnectInfo(
                SocketAddr::from(([127, 0, 0, 1], 12345)),
            )));
            let response = app
                .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            let metadata: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
            assert_eq!(metadata["issuer"], env.issuer_url);
            assert_eq!(
                metadata["authorization_endpoint"],
                format!("{}/authorize", env.issuer_url)
            );
            let keys = metadata
                .as_object()
                .ok_or("missing discovery object")?
                .keys();
            for key in keys {
                assert!(!key.ends_with("_organization_id_parameter_supported"));
                if key.ends_with("_authorization_endpoint") {
                    assert_eq!(key, "device_authorization_endpoint");
                }
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

async fn pushed_request(state: &AppState, sid: &str, mode: &str) -> TestResult {
    let prompt = match mode {
        "par-no-prompt" | "par-outer-prompt" => None,
        "par-silent-conflict" => Some("none consent"),
        _ => Some("consent"),
    };
    let uri = authorize_uri(state, prompt)?;
    let mut fields: Vec<(String, String)> =
        serde_urlencoded::from_str(uri.split_once('?').ok_or("query missing")?.1)?;
    if mode == "par-duplicate-prompt" {
        fields.push(("prompt".to_string(), "none".to_string()));
    }
    let (status, body) = send(
        state,
        sid,
        "/par",
        Some(
            fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
        ),
        None,
    )
    .await?;
    if matches!(mode, "par-duplicate-prompt" | "par-silent-conflict") {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body)?["error"],
            "invalid_request"
        );
        return Ok(());
    }
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let value: Value = serde_json::from_str(&body)?;
    let request_uri = value["request_uri"].as_str().ok_or("request_uri missing")?;
    let mut fields = vec![("client_id", CLIENT), ("request_uri", request_uri)];
    if mode == "par-outer-prompt" {
        fields.push(("prompt", "consent"));
    }
    let uri = format!("/authorize?{}", serde_urlencoded::to_string(fields)?);
    let (status, body) = send(state, sid, &uri, None, None).await?;
    if mode == "par-outer-prompt" {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body)?["error"],
            "invalid_request"
        );
    } else if mode == "par-no-prompt" {
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = redeem(state, sid, &body).await?;
        assert!(token.get("refresh_token").is_none());
        assert!(!token["scope"]
            .as_str()
            .ok_or("scope missing")?
            .split(' ')
            .any(|s| s == "offline_access"));
    } else {
        assert_eq!(status, StatusCode::OK, "{body}");
        complete_decision(state, sid, transaction(&body)?, "approve").await?;
    }
    Ok(())
}

async fn run(mode: &str) -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL is required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let (state, sid) = fixture(&pool, &env).await?;
        scenario(&state, &sid, mode).await
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_without_prompt_ignores_offline() -> TestResult {
    run("no-prompt").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_approve_then_refresh() -> TestResult {
    run("approve").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_deny_is_final() -> TestResult {
    run("deny").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_session_origin_and_csrf_binding() -> TestResult {
    run("binding").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_expired_transaction_is_rejected() -> TestResult {
    run("expired").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_silent_prompt_conflict_is_rejected() -> TestResult {
    run("silent-conflict").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_concurrent_decisions_issue_once() -> TestResult {
    run("concurrent").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_explicit_resource_survives_refresh() -> TestResult {
    run("resource").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_changed_request_is_rejected() -> TestResult {
    run("changed-request").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_current_client_scope_is_rechecked() -> TestResult {
    run("changed-policy").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_database_failure_does_not_approve() -> TestResult {
    run("storage-failure").await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_par_approve_then_refresh() -> TestResult {
    run("par-approve").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_par_without_prompt_ignores_offline() -> TestResult {
    run("par-no-prompt").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_par_outer_prompt_is_rejected() -> TestResult {
    run("par-outer-prompt").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_par_duplicate_prompt_is_rejected() -> TestResult {
    run("par-duplicate-prompt").await
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn offline_consent_http_par_silent_prompt_conflict_is_rejected() -> TestResult {
    run("par-silent-conflict").await
}
