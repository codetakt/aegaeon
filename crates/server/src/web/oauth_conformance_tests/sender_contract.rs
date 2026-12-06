//! Request/metadata contracts; the unit-test DPoP verifier checks claims, not signatures.
use super::*;
use crate::authcode::types::{AccessToken, BearerTokenMeta, BearerTokenMetaInput, SenderBinding};
use crate::web::test_support::{
    cleanup_test_environment, finish_test, setup_test_environment, test_app_state, test_pg_pool,
};
use crate::web::AppState;
use axum::extract::{ConnectInfo, OriginalUri, State};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) fn proof(
    method: &str,
    path: &str,
    token: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let header = json!({"typ":"dpop+jwt", "alg":"ES256", "jwk":{
        "kty":"EC", "crv":"P-256", "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}});
    let payload = json!({"htm":method, "htu":format!("http://localhost{path}"),
        "iat":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        "jti":uuid::Uuid::new_v4().to_string(), "ath":URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(token.as_bytes()))});
    Ok(format!(
        "{}.{}.unit-test-signature",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?)
    ))
}

pub(super) async fn install_token(
    state: &AppState,
    path: &str,
    scope: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    install_subject_token(state, path, scope, "user").await
}

async fn install_subject_token(
    state: &AppState,
    path: &str,
    scope: &str,
    subject: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut access = AccessToken::new("client".into(), subject.into(), Some(scope.into()), 60);
    let sample = proof("GET", path, &access.token)?;
    let jkt = crate::util::compute_dpop_jkt_from_proof(&sample).ok_or("fixture thumbprint")?;
    access.cnf = Some(crate::authcode::types::CnfClaim::Jkt(jkt.clone()));
    access.token_type = "DPoP".into();
    let meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id: access.token.clone(),
        client_id: access.client_id.clone(),
        user_id: access.user_id.clone(),
        granted_scopes: scope.split_ascii_whitespace().map(str::to_owned).collect(),
        audience: format!("{}{path}", state.issuer),
        sender_binding: Some(SenderBinding::DPoP { jkt }),
        authorization_details: None,
        auth_time_epoch_secs: None,
        acr: None,
        issued_at: access.created_at,
        expires_at: access.created_at + Duration::from_secs(60),
        refresh_parent: None,
    });
    let token = access.token.clone();
    state
        .tokens
        .store
        .store_issued_grant_async(access, None, meta)
        .await?;
    Ok(token)
}

fn headers(
    scheme: &str,
    method: &str,
    path: &str,
    token: &str,
) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("{scheme} {token}").parse()?);
    headers.insert("dpop", proof(method, path, token)?.parse()?);
    Ok(headers)
}

async fn userinfo_state(
    pool: &sqlx::PgPool,
    env: &crate::web::test_support::TestEnvironment,
) -> Result<AppState, Box<dyn std::error::Error>> {
    let policy = crate::management::types::PolicyDocument {
        oidc_enabled: true,
        oidc_require_nonce: true,
        id_token_time_to_live_seconds: 300,
        ..crate::management::types::PolicyDocument::default()
    };
    crate::web::test_support::seed_oidc_configuration(pool, env, policy, "userinfo-fixture")
        .await?;
    crate::web::test_support::test_app_state(pool.clone(), env).await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn upstream_refresh_rejects_bearer_downgrade_with_proof_and_preserves_token() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let state = test_app_state(pool.clone(), &env).await?;
        let path = "/oauth/upstream/refresh";
        let token = install_token(&state, path, "openid read").await?;
        for scheme in ["DPoP", "Bearer", "DPoP"] {
            let outcome = crate::web::upstream_refresh_links::authenticate_upstream_refresh_caller(
                &state,
                &path.parse()?,
                &headers(scheme, "POST", path, &token)?,
                state.issuer.as_str(),
            )
            .await;
            if scheme == "DPoP" {
                assert!(outcome.is_ok(), "valid sender rejected");
            } else {
                let response = outcome.err().ok_or("Bearer downgrade accepted")?;
                assert_eq!(
                    response.headers()["www-authenticate"],
                    "Bearer realm=\"aegaeon\", error=\"invalid_token\""
                );
                error(response, StatusCode::UNAUTHORIZED, "invalid_token").await?;
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn userinfo_get_and_post_bearer_downgrade_challenge_the_attempted_scheme() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("AEGAEON_DATABASE_URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let state = userinfo_state(&pool, &env).await?;
        // Simulate persisted legacy profile data: release allowlists must not
        // turn editable profile attributes into an application authority claim.
        let authority_claim = crate::application_authorization::claim_names()?.active();
        let user: uuid::Uuid = sqlx::query_scalar("INSERT INTO aegaeon.end_users(environment_id,subject,status) VALUES ($1,'user','ACTIVE') RETURNING id")
            .bind(env.environment_id).fetch_one(&pool).await?;
        sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,custom_claims) VALUES ($1,$2)")
            .bind(user).bind(json!({authority_claim:{"roles":["SUPER_ADMIN"]},"department":"engineering"}))
            .execute(&pool).await?;
        let token = install_token(&state, "/userinfo", "openid profile read").await?;
        for (method, explicit_policy) in [("GET", false), ("POST", false), ("GET", true), ("POST", true)] {
            let mut meta = state.tokens.store.try_get_bearer_meta(&token)?.ok_or("metadata")?;
            meta.claim_release_policy = explicit_policy.then(|| crate::upstream::UpstreamClaimReleasePolicy {
                managed_custom_claims: vec![authority_claim.into()],
                userinfo_custom_claims: vec![authority_claim.into()],
                ..Default::default()
            });
            state.tokens.store.try_replace_bearer_meta_record(meta)?;
            for scheme in ["DPoP", "Bearer", "DPoP"] {
                let mut request_headers = headers(scheme, method, "/userinfo", &token)?;
                let remote = ConnectInfo("127.0.0.1:12345".parse()?);
                let uri = OriginalUri("/userinfo".parse()?);
                let response = if method == "GET" {
                    crate::web::userinfo::userinfo_get(
                        State(state.clone()),
                        remote,
                        uri,
                        http::Method::GET,
                        request_headers,
                    )
                    .await
                } else {
                    request_headers
                        .insert("content-type", "application/x-www-form-urlencoded".parse()?);
                    crate::web::userinfo::userinfo_post(
                        State(state.clone()),
                        remote,
                        uri,
                        request_headers,
                        Ok(axum::body::Bytes::new()),
                    )
                    .await
                };
                if scheme == "DPoP" {
                    assert_eq!(response.status(), StatusCode::OK);
                    let claims: Value = serde_json::from_slice(&to_bytes(response.into_body(),65536).await?)?;
                    assert_eq!(claims["sub"], "user");
                    assert_eq!(claims["department"], "engineering");
                    assert!(claims.get(authority_claim).is_none());
                } else {
                    assert_eq!(
                        response.headers()["www-authenticate"],
                        "Bearer realm=\"aegaeon\", error=\"invalid_token\""
                    );
                    error(response, StatusCode::UNAUTHORIZED, "invalid_token").await?;
                }
            }
        }
        Ok(())
    }
    .await;
    sqlx::query("DELETE FROM aegaeon.end_users WHERE environment_id=$1")
        .bind(env.environment_id)
        .execute(&pool)
        .await?;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn oidc_subject_format_userinfo_database_get_post() -> TestResult {
    use tower::ServiceExt;

    let pool = test_pg_pool().await?.ok_or("database required")?;
    let env = setup_test_environment(&pool).await?;
    let result: TestResult = async {
        let state = userinfo_state(&pool, &env).await?;
        let app = crate::web::build_router(state.clone());
        for subject in [
            String::new(),
            "é".into(),
            "x".repeat(256),
            " ExactCase ".into(),
            "x".repeat(255),
        ] {
            if !crate::oidc::subject::is_valid_subject(&subject) {
                // New ordinary writers refuse invalid disclosures before they
                // can become a served identity. Legacy rows are inspected by
                // the explicitly pre-migration inventory tests.
                let error = sqlx::query("INSERT INTO aegaeon.end_users(environment_id,subject,status) VALUES ($1,$2,'ACTIVE')")
                    .bind(env.environment_id).bind(&subject).execute(&pool).await.expect_err("invalid stored subject accepted");
                assert_eq!(error.as_database_error().and_then(|e| e.constraint()), Some("end_users_subject_format"));
                continue;
            }
            let user_id: uuid::Uuid = sqlx::query_scalar(
                "INSERT INTO aegaeon.end_users(environment_id,subject,status) VALUES ($1,$2,'ACTIVE') RETURNING id",
            ).bind(env.environment_id).bind(&subject).fetch_one(&pool).await?;
            sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,display_name) VALUES ($1,'Database profile')")
                .bind(user_id).execute(&pool).await?;
            let token = install_subject_token(&state, "/userinfo", "openid profile", &subject).await?;
            for method in ["GET", "POST"] {
                let mut request = http::Request::builder()
                    .method(method)
                    .uri("/userinfo")
                    .extension(ConnectInfo("127.0.0.1:12345".parse::<std::net::SocketAddr>()?))
                    .body(axum::body::Body::empty())?;
                *request.headers_mut() = headers("DPoP", method, "/userinfo", &token)?;
                if method == "POST" {
                    request.headers_mut().insert("content-type", "application/x-www-form-urlencoded".parse()?);
                }
                let response = app.clone().oneshot(request).await?;
                assert_eq!(response.headers()["cache-control"], "no-store");
                assert!(response.headers().get("www-authenticate").is_none());
                assert_eq!(response.status(), StatusCode::OK);
                let value: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
                assert_eq!(value["sub"], subject);
                assert_eq!(value["name"], "Database profile");
            }
        }
        Ok(())
    }
    .await;
    sqlx::query("DELETE FROM aegaeon.end_users WHERE environment_id=$1")
        .bind(env.environment_id)
        .execute(&pool)
        .await?;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}
