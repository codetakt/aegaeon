use super::*;

async fn session(f: &Fixture, claims: Value) -> TestResult<crate::web::auth_session::AuthSession> {
    let exchange = f.signed_exchange(&f.request, claims)?;
    let response =
        persist_bound_upstream_callback(&f.state, &f.request, &exchange, "original-authentication")
            .await;
    f.success_session(response).await
}

fn claims(f: &Fixture, subject: &str, now: u64) -> Value {
    json!({"iss":f.request.issuer,"sub":subject,"aud":"client","iat":now,
        "exp":now+3600,"auth_time":now-30,"nonce":"nonce",
        "acr":"urn:example:two-factors","amr":["pwd","otp"]})
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL"]
async fn pg_organizations_original_authentication_retains_signed_facts_and_exact_owner(
) -> TestResult {
    let f = Fixture::new().await?;
    let now = now_epoch_secs()?;
    let session = session(&f, claims(&f, "private-upstream-subject", now)).await?;
    let evidence = session.original_authentication.ok_or("original evidence")?;
    let owner = f.owner(&f.request, "private-upstream-subject").await?;
    assert_eq!(evidence.user_id, owner.0);
    assert_eq!(evidence.subject, owner.1);
    assert_eq!(evidence.context, f.request.context);
    assert_eq!(evidence.issuer, f.request.issuer);
    assert_eq!(evidence.upstream_client_id, f.request.client_id);
    assert_eq!(evidence.account_link_provenance, owner.2);
    assert_eq!(evidence.account_link_revision, owner.3);
    assert_eq!(evidence.auth_time, i64::try_from(now - 30)?);
    assert_eq!(evidence.acr.as_deref(), Some("urn:example:two-factors"));
    assert_eq!(evidence.amr, Some(vec!["pwd".into(), "otp".into()]));
    assert!(evidence.matches_session(
        &session.user_id,
        i64::try_from(session.auth_time_epoch_secs)?,
        i64::try_from(session.created_at_epoch_secs)?
    ));
    let serialized = serde_json::to_string(&evidence)?;
    assert!(!serialized.contains("private-upstream-subject"));
    assert!(!serialized.contains("access-token"));
    f.cleanup().await
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL"]
async fn pg_organizations_original_authentication_never_uses_requested_acr_or_iat_fallback(
) -> TestResult {
    let mut f = Fixture::new().await?;
    f.request.acr = Some("urn:example:two-factors".into());
    let now = now_epoch_secs()?;
    let mut absent = claims(&f, "no-assurance", now);
    absent.as_object_mut().ok_or("claims")?.remove("acr");
    absent.as_object_mut().ok_or("claims")?.remove("amr");
    assert!(
        f.signed_exchange(&f.request, absent.clone()).is_err(),
        "requested ACR already requires a corresponding signed claim"
    );
    f.request.acr = None;
    std::sync::Arc::make_mut(&mut f.state.cfg).default_acr = Some("urn:example:two-factors".into());
    let ordinary = session(&f, absent).await?;
    assert_eq!(
        ordinary.acr, f.state.cfg.default_acr,
        "existing configured ACR behavior"
    );
    let evidence = ordinary
        .original_authentication
        .ok_or("explicit signed time")?;
    assert_eq!(evidence.acr, None, "configured ACR is not evidence");
    assert_eq!(evidence.amr, None);
    let mut no_time = claims(&f, "no-auth-time", now);
    no_time.as_object_mut().ok_or("claims")?.remove("auth_time");
    let ordinary = session(&f, no_time).await?;
    assert_eq!(
        ordinary.auth_time_epoch_secs, now,
        "ordinary legacy compatibility"
    );
    assert!(
        ordinary.original_authentication.is_none(),
        "iat cannot become signed auth_time evidence"
    );
    assert_eq!(
        ordinary.origin,
        Some(crate::web::auth_session::AuthenticationOrigin::Upstream {
            connection_id: f.request.context.connection_id
        })
    );
    f.cleanup().await
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL"]
async fn pg_organizations_original_authentication_bounds_optional_assurance_claims() -> TestResult {
    let f = Fixture::new().await?;
    let now = now_epoch_secs()?;
    for (index, amr) in [
        json!(["pwd", "pwd"]),
        json!([]),
        json!(["pwd\n"]),
        json!(["x".repeat(129)]),
        json!((0..17).map(|i| format!("method{i}")).collect::<Vec<_>>()),
    ]
    .into_iter()
    .enumerate()
    {
        let mut raw = claims(&f, &format!("bounded-{index}"), now);
        raw["amr"] = amr;
        assert!(session(&f, raw).await?.original_authentication.is_none());
    }
    let mut oversized = claims(&f, "oversized-acr", now);
    oversized["acr"] = json!("x".repeat(257));
    assert!(session(&f, oversized)
        .await?
        .original_authentication
        .is_none());
    f.cleanup().await
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL"]
async fn pg_organizations_federated_retry_requires_new_signed_authentication_time() -> TestResult {
    use crate::web::{
        authorization_consent_tests as consent, authorize_context, authorize_input,
        authorize_reauthentication,
    };
    let mut f = Fixture::new().await?;
    f.prepare_scoped().await?;
    let (state, _sid) = consent::fixture(&f.pool, &f.env).await?;
    f.state = state;
    let now = now_epoch_secs()?;
    let original_claims = claims(&f, "federated-retry", now);
    let first = session(&f, original_claims.clone()).await?;
    let fact = first
        .original_authentication
        .ok_or("missing original authentication")?;
    assert_eq!(
        authorize_reauthentication::federated::sign_in_path(&f.state, &fact)
            .await
            .map_err(|r| r.status().to_string())?,
        "/oauth/upstream/jit-test/authorize"
    );
    let uri = consent::authorize_uri(&f.state, Some("consent"))?.parse()?;
    let input = authorize_input::AdmittedAuthorizationInput::query(&uri)
        .map_err(|_| "authorization input")?;
    let ctx = authorize_context::build_authorize_input_context(
        &f.state,
        input,
        None,
        &f.state.issuer,
        "federated-retry".into(),
        f.state.presentation.default_locale(),
    )
    .await
    .map_err(|r| r.status().to_string())?;
    let (resume, cookie) = authorize_reauthentication::start_fresh_organization_login(
        &f.state,
        &ctx,
        None,
        Some(&fact),
    )
    .await
    .map_err(|r| r.status().to_string())?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        cookie.split(';').next().ok_or("receipt cookie")?.parse()?,
    );
    assert!(
        authorize_reauthentication::bind_form(&f.state, &headers, Some(&resume), "local-form")
            .await
            .is_err()
    );
    let mut request = f.request.clone();
    request.return_to = Some(resume.clone());
    request.issued_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now - 5);
    let exchange = f.signed_exchange(&request, original_claims.clone())?;
    let browser = CallbackBrowser {
        headers: &headers,
        request_id: "federated-retry",
    };
    let denied = persist_callback_for_browser(&f.state, &request, &exchange, browser).await;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    assert!(denied.headers().get(header::SET_COOKIE).is_none());
    // This provider only includes optional claims explicitly requested in the ID Token.
    let provider_claims = |return_to: Option<&str>| -> TestResult<Value> {
        let url = crate::web::upstream_authorize::flow::query_tests::provider_authorization_url(
            &request.issuer,
            return_to,
        )?;
        let requested = url
            .query_pairs()
            .find(|(key, _)| key == "claims")
            .map(|(_, raw)| serde_json::from_str::<Value>(&raw))
            .transpose()?;
        let mut response = original_claims.clone();
        response
            .as_object_mut()
            .ok_or("claims")?
            .remove("auth_time");
        if requested
            .as_ref()
            .and_then(|claims| claims.pointer("/id_token/auth_time"))
            .is_some()
        {
            response["auth_time"] = json!(now - 3);
        }
        Ok(response)
    };
    assert!(provider_claims(None)?.get("auth_time").is_none());
    let exchange = f.signed_exchange(&request, provider_claims(request.return_to.as_deref())?)?;
    let accepted = persist_callback_for_browser(&f.state, &request, &exchange, browser).await;
    assert_eq!(accepted.status(), StatusCode::FOUND);
    assert_eq!(accepted.headers()[header::LOCATION], resume);
    assert_eq!(
        f.success_session(accepted).await?.auth_time_epoch_secs,
        now - 3
    );
    f.cleanup().await
}

#[tokio::test]
#[ignore = "requires PostgreSQL; the saved-permission owner is bound to the live upstream link"]
async fn pg_saved_permissions_rechecks_upstream_link_before_showing_approvals() -> TestResult {
    check_saved_permission_owner(true).await?;
    check_saved_permission_owner(false).await
}

async fn check_saved_permission_owner(signed_auth_time: bool) -> TestResult {
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use tower::ServiceExt;

    let mut f = Fixture::new().await?;
    let namespace =
        crate::config::RuntimeStateNamespace::from_generation(f.env.environment_id, Uuid::new_v4());
    f.state.browser_auth.auth_sessions = std::sync::Arc::new(
        crate::web::AuthSessionStore::postgres_for_contact_tests(f.pool.clone(), &namespace),
    );
    let now = now_epoch_secs()?;
    let mut token_claims = claims(&f, "permissions-owner", now);
    if !signed_auth_time {
        token_claims
            .as_object_mut()
            .ok_or("claims")?
            .remove("auth_time");
    }
    let exchange = f.signed_exchange(&f.request, token_claims)?;
    let callback =
        persist_bound_upstream_callback(&f.state, &f.request, &exchange, "permissions").await;
    let cookie = callback
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("session cookie")?
        .to_str()?
        .split(';')
        .next()
        .ok_or("cookie pair")?
        .to_owned();
    let browser = f.success_session(callback).await?;
    assert_eq!(browser.original_authentication.is_some(), signed_auth_time);
    let link = if signed_auth_time {
        browser
            .original_authentication
            .ok_or("signed facts")?
            .account_link_id
    } else {
        browser
            .upstream_owner
            .ok_or("verified account link")?
            .account_link_id
    };
    let list = || async {
        let mut request = Request::builder()
            .uri("/auth/permissions")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())?;
        request
            .extensions_mut()
            .insert(ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                443,
            ))));
        TestResult::Ok(
            crate::web::router::build_router(f.state.clone())
                .oneshot(request)
                .await?
                .status(),
        )
    };
    assert_eq!(list().await?, StatusCode::OK);
    sqlx::query("UPDATE aegaeon.connections SET status='DISABLED' WHERE id=$1")
        .bind(f.request.context.connection_id)
        .execute(&f.pool)
        .await?;
    assert_eq!(list().await?, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE aegaeon.connections SET status='ACTIVE' WHERE id=$1")
        .bind(f.request.context.connection_id)
        .execute(&f.pool)
        .await?;
    assert_eq!(list().await?, StatusCode::OK);
    sqlx::query("DELETE FROM aegaeon.account_links WHERE id=$1")
        .bind(link)
        .execute(&f.pool)
        .await?;
    assert_eq!(list().await?, StatusCode::UNAUTHORIZED);
    f.cleanup().await
}
