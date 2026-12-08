//! Managed registration, real PAR and browser login, followed by bound token operations.
use super::*;
mod boundaries;
mod lifecycle;
mod postgres;
mod publication;
use crate::offline_consent::{policy, registration, GrantKind, Target};
use crate::web::authorization_consent_tests::reauthentication::{Browser, Page};
use crate::web::test_support::native_dpop::proof;
use aegaeon_crypto::signing::{Ed25519KeyData, Ed25519SigningKey};
use std::collections::BTreeSet;

async fn active_policy(
    pool: &sqlx::PgPool,
    environment: uuid::Uuid,
) -> TestResult<crate::management::types::PolicyDocument> {
    let policy: Value = sqlx::query_scalar(
        "SELECT configuration_document->'policy' FROM aegaeon.active_runtime_environments WHERE environment_id=$1",
    ).bind(environment).fetch_one(pool).await?;
    Ok(serde_json::from_value(policy)?)
}

async fn connect_shared_stores(state: &mut AppState) -> TestResult {
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id);
    crate::web::token_exchange::tests::use_redis_namespace(state, &namespace).await?;
    let policy = active_policy(&state.db_pool, state.environment_id).await?;
    state.browser_auth.auth_sessions = Arc::new(crate::web::AuthSessionStore::from_postgres(
        &policy,
        state.db_pool.clone(),
        &namespace,
    )?);
    request_objects::shared_request_stores(state).await
}

async fn prepare(f: &Fixture, kind: GrantKind, lifetime_seconds: i32) -> TestResult<AppState> {
    let mut effective = active_policy(&f.pool, f.env.environment_id).await?;
    effective.oidc_enabled = true;
    effective.oidc_enable_userinfo = true;
    effective.oidc_require_nonce = true;
    effective.sender_constraint = crate::management::types::PolicySenderConstraint::Dpop;
    effective.require_client_auth_par = true;
    effective.pkce_required = true;
    crate::web::test_support::seed_oidc_configuration(
        &f.pool,
        &f.env,
        effective,
        "offline-userinfo",
    )
    .await?;
    let mut state = configured_discovery(f).await?;
    sqlx::query(
        "UPDATE aegaeon.oauth_profiles SET sender_constrained='DPOP'
        WHERE environment_id=$1 AND is_default",
    )
    .bind(state.environment_id)
    .execute(&f.pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.environment_policies
        (environment_id,configuration_version_id,pkce_required,dcr_enabled,allowed_signing_algorithms,
         allowed_grant_types,access_token_time_to_live_seconds,refresh_token_time_to_live_seconds,
         authorization_code_time_to_live_seconds,id_token_time_to_live_seconds,sender_constrained,
         enforce_refresh_sender_binding,retain_refresh_chain,oidc_enabled)
        SELECT id,active_configuration_version_id,true,false,ARRAY['RS256'],ARRAY['authorization_code','refresh_token'],
        300,1800,60,300,'DPOP',true,true,true FROM aegaeon.environments WHERE id=$1")
        .bind(state.environment_id).execute(&f.pool).await?;
    sqlx::query("UPDATE aegaeon.clients SET dpop_bound_access_tokens=true,
        allowed_scopes=ARRAY['read','documents','openid','offline_access','email','profile', $3]::text[]
        WHERE environment_id=$1 AND client_identifier=$2")
        .bind(state.environment_id).bind(OWNER).bind(DISCOVERY_SCOPE).execute(&f.pool).await?;
    crate::web::test_support::reload_authorization_runtime(&mut state).await?;
    state
        .runtime_authority
        .try_synchronize_client_projection_from_database(&state.db_pool, state.clients.as_ref())
        .await?;
    connect_shared_stores(&mut state).await?;
    assert!(state.oidc.userinfo_endpoint.is_some());
    assert!(state.require_subject_namespace().is_ok());
    let id = sqlx::query_scalar(
        "SELECT id FROM aegaeon.clients WHERE environment_id=$1 AND client_identifier=$2",
    )
    .bind(state.environment_id)
    .bind(OWNER)
    .fetch_one(&f.pool)
    .await?;
    let mut tx = f.pool.begin().await?;
    let client = registration::current(&mut tx, state.environment_id, id, true)
        .await?
        .ok_or("managed registration not eligible")?;
    let target = Target {
        kind,
        resource: crate::resource_audience::userinfo(&state.issuer),
        audience: (kind == GrantKind::OrganizationOffline)
            .then(|| crate::resource_audience::organizations(&state.issuer)),
    };
    let scopes = match kind {
        GrantKind::OidcOffline => ["openid", "offline_access", "email", "profile"].as_slice(),
        GrantKind::OrganizationOffline => ["read", "offline_access"].as_slice(),
    }
    .iter()
    .map(|v| v.to_string())
    .collect();
    let privileges = if kind == GrantKind::OrganizationOffline {
        BTreeSet::from([PRIVILEGE.into()])
    } else {
        BTreeSet::new()
    };
    let terms = policy::Conditions {
        reference: "approved-connection".into(),
        description: "Background access to the requested resource".into(),
        scopes,
        privileges,
        lifetime_seconds,
    };
    assert!(terms.valid_for(&client, &target));
    assert!(
        client
            .permits_target(&mut tx, &target, &terms.privileges, true)
            .await?
    );
    policy::enable(&mut tx, &client.binding, &target, &terms, 0)
        .await?
        .ok_or("expected new operator policy")?;
    tx.commit().await?;
    Ok(state)
}

struct Pushed {
    uri: String,
    verifier: String,
}

async fn push(
    state: &AppState,
    key: &Ed25519KeyData,
    kind: GrantKind,
    prompt: Option<&str>,
    scope: &str,
) -> TestResult<Pushed> {
    let details = (kind == GrantKind::OrganizationOffline).then(|| {
        json!([{
        "type": GRANT_TYPE, "locations": [crate::resource_audience::organizations(&state.issuer)],
        "organizations": [{"identifier": IDENTIFIER, "privileges": [PRIVILEGE]}]
    }]).to_string()
    });
    push_with_details(state, key, prompt, scope, details.as_deref()).await
}

async fn push_with_details(
    state: &AppState,
    key: &Ed25519KeyData,
    prompt: Option<&str>,
    scope: &str,
    details: Option<&str>,
) -> TestResult<Pushed> {
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let nonce = uuid::Uuid::new_v4().to_string();
    let resource = crate::resource_audience::userinfo(&state.issuer);
    let mut fields = vec![
        ("client_id", OWNER),
        ("response_type", "code"),
        ("redirect_uri", "https://example.test/cb"),
        ("scope", scope),
        ("resource", resource.as_str()),
        ("state", "organization-browser"),
        ("iss", state.issuer.as_str()),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    if let Some(details) = details {
        fields.push(("authorization_details", details))
    }
    if let Some(prompt) = prompt {
        fields.push(("prompt", prompt))
    }
    let (status, pushed) = request_objects::par(state, key, &fields).await?;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "PAR error {}: {}",
        pushed["error"],
        pushed["error_description"]
    );
    let uri = format!(
        "/authorize?{}",
        serde_urlencoded::to_string([
            (
                "request_uri",
                pushed["request_uri"].as_str().ok_or("missing PAR URI")?
            ),
            ("client_id", OWNER)
        ])?
    );
    Ok(Pushed { uri, verifier })
}

async fn signin(
    state: &AppState,
    browser: &mut Browser,
    pushed: &Pushed,
    subject: &str,
    password: &str,
) -> TestResult<Page> {
    let first = browser.request(state, &pushed.uri, None).await?;
    assert_eq!(
        first.status,
        StatusCode::FOUND,
        "fresh browser must sign in"
    );
    let returned = super::stale_session::sign_in(
        browser,
        state,
        &first.location.ok_or("login location")?,
        subject,
        password,
    )
    .await?;
    browser.request(state, &returned, None).await
}

#[track_caller]
fn issued_code(page: &Page, issuer: &str) -> TestResult<String> {
    if page.status == StatusCode::OK {
        return code(&page.body, issuer);
    }
    if page.status != StatusCode::FOUND {
        let error = serde_json::from_str::<Value>(&page.body).ok();
        let field = |name| {
            error
                .as_ref()
                .and_then(|v| v.get(name))
                .and_then(Value::as_str)
        };
        return Err(format!(
            "authorization returned {} ({:?}, {:?})",
            page.status,
            field("error"),
            field("error_description")
        )
        .into());
    }
    let url = url::Url::parse(
        page.location
            .as_deref()
            .ok_or("missing authorization redirect")?,
    )?;
    assert_eq!(url.origin().ascii_serialization(), "https://example.test");
    assert_eq!(url.path(), "/cb");
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(pairs.get("iss").map(|s| s.as_ref()), Some(issuer));
    assert_eq!(
        pairs.get("state").map(|s| s.as_ref()),
        Some("organization-browser")
    );
    pairs.get("code").map(|v| v.to_string()).ok_or_else(|| {
        format!(
            "missing code; authorization error {}",
            pairs.get("error").map_or("unspecified", |e| e.as_ref())
        )
        .into()
    })
}

async fn redeem(
    state: &AppState,
    key: &Ed25519KeyData,
    pushed: &Pushed,
    code: &str,
) -> TestResult<(StatusCode, Value)> {
    let signed = proof(state, key, json!({}))?;
    http(
        state,
        "/token",
        OWNER,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", &pushed.verifier),
            ("redirect_uri", "https://example.test/cb"),
        ],
        Some(&signed),
        false,
    )
    .await
}

async fn refresh(
    state: &AppState,
    key: &Ed25519KeyData,
    token: &str,
) -> TestResult<(StatusCode, Value)> {
    let signed = proof(state, key, json!({}))?;
    http(
        state,
        "/token",
        OWNER,
        &[("grant_type", "refresh_token"), ("refresh_token", token)],
        Some(&signed),
        false,
    )
    .await
}

async fn userinfo(
    state: &AppState,
    key: &Ed25519KeyData,
    token: &str,
    method: Method,
) -> TestResult<(StatusCode, Value)> {
    issuer_resource(state, key, token, method, "/userinfo").await
}

async fn issuer_resource(
    state: &AppState,
    key: &Ed25519KeyData,
    token: &str,
    method: Method,
    path: &str,
) -> TestResult<(StatusCode, Value)> {
    let signed = proof(
        state,
        key,
        json!({"htu":format!("{}{path}",state.issuer),"htm":method.as_str(),
        "ath":URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))}),
    )?;
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("DPoP {token}"))
        .header("DPoP", signed)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12543))));
    let res = crate::web::build_router(state.clone()).oneshot(req).await?;
    let status = res.status();
    let body = serde_json::from_slice(&to_bytes(res.into_body(), 65536).await?)?;
    Ok((status, body))
}

async fn exchange(
    state: &AppState,
    key: &Ed25519KeyData,
    parent: &str,
    audience: &str,
) -> TestResult<(StatusCode, Value)> {
    let details=json!([{"type":crate::organizations::ORGANIZATION_ACCESS_TYPE,"identifier":IDENTIFIER,"privileges":[PRIVILEGE]}]).to_string();
    let signed = proof(state, key, json!({}))?;
    http(
        state,
        "/token",
        OWNER,
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", parent),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", audience),
            ("authorization_details", &details),
        ],
        Some(&signed),
        false,
    )
    .await
}

async fn context(state: &AppState, key: &Ed25519KeyData, token: &str) -> TestResult<StatusCode> {
    let signed = proof(
        state,
        key,
        json!({"htu":format!("{}{PATH}",state.issuer),"htm":"GET","ath":URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))}),
    )?;
    Ok(get(
        state,
        Method::GET,
        PATH,
        Some(&format!("DPoP {token}")),
        Some(&signed),
        "",
    )
    .await?
    .0)
}

async fn local_account(f: &Fixture) -> TestResult<(String, String)> {
    let subject = format!("organization-user-{}", f.users[1]);
    let password = uuid::Uuid::new_v4().to_string();
    let hash = crate::local_credentials::hash_password(&password)?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash) VALUES($1,$2)")
        .bind(f.users[1]).bind(hash).execute(&f.pool).await?;
    // Installing a credential invalidates sessions at or before that database second.
    // The sign-ins here exercise a previously provisioned account.
    sqlx::query("SELECT pg_sleep(greatest(0,organization_reauthentication_after+1-extract(epoch FROM clock_timestamp()))::double precision)
                 FROM aegaeon.end_users WHERE environment_id=$1 AND id=$2")
        .bind(f.env.environment_id).bind(f.users[1]).execute(&f.pool).await?;
    Ok((subject, password))
}

fn scopes(kind: GrantKind) -> &'static str {
    match kind {
        GrantKind::OidcOffline => "openid offline_access email",
        GrantKind::OrganizationOffline => "read offline_access",
    }
}

async fn roundtrip(f: &Fixture, state: &AppState, kind: GrantKind) -> TestResult {
    let a = Ed25519SigningKey::generate()?;
    let b = Ed25519SigningKey::generate()?;
    let (subject, password) = local_account(f).await?;
    let scope = scopes(kind);
    let first = push(state, &a, kind, None, scope).await?;
    let mut origin = Browser {
        language: Some("en"),
        ..Browser::default()
    };
    let form = signin(state, &mut origin, &first, &subject, &password).await?;
    let redirected_error = form.location.as_deref().and_then(|location| {
        url::Url::parse(location).ok().map(|url| {
            url.query_pairs()
                .filter(|(field, _)| matches!(field.as_ref(), "error" | "error_description"))
                .map(|(_, value)| value.into_owned())
                .collect::<Vec<_>>()
        })
    });
    assert_eq!(
        form.status,
        StatusCode::OK,
        "consent form: {redirected_error:?}"
    );
    assert!(
        form.body.contains("name=\"remember\" value=\"yes\">"),
        "missing initially unchecked offline choice"
    );
    let approved = origin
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
    assert_eq!(approved.status, StatusCode::OK, "approval failed");
    let code_a = issued_code(&approved, &state.issuer)?;
    assert!(redeem(state, &b, &first, &code_a)
        .await?
        .0
        .is_client_error());
    let (status, tokens_a) = redeem(state, &a, &first, &code_a).await?;
    assert_eq!(status, StatusCode::OK, "{}", tokens_a["error"]);
    let root_a = tokens_a["refresh_token"]
        .as_str()
        .ok_or("missing first refresh token")?;
    let second = push(state, &b, kind, None, scope).await?;
    let mut next = Browser {
        language: Some("ja"),
        ..Browser::default()
    };
    let reused = signin(state, &mut next, &second, &subject, &password).await?;
    assert!(!reused.body.contains("action=\"/auth/consent\""));
    let code_b = issued_code(&reused, &state.issuer)?;
    assert!(redeem(state, &a, &second, &code_b)
        .await?
        .0
        .is_client_error());
    let (status, tokens_b) = redeem(state, &b, &second, &code_b).await?;
    assert_eq!(status, StatusCode::OK, "{}", tokens_b["error"]);
    let root_b = tokens_b["refresh_token"]
        .as_str()
        .ok_or("missing second refresh token")?;
    assert!(refresh(state, &a, root_b).await?.0.is_client_error());
    assert!(refresh(state, &b, root_a).await?.0.is_client_error());
    let (status, rotated) = refresh(state, &b, root_b).await?;
    assert_eq!(status, StatusCode::OK, "{}", rotated["error"]);
    let access = rotated["access_token"]
        .as_str()
        .ok_or("refreshed access token")?;
    let meta = state
        .tokens
        .store
        .try_get_bearer_meta(access)?
        .ok_or("access metadata")?;
    let dep = meta.offline_dependency.ok_or("missing saved authority")?;
    assert!(dep.approval_id.is_some());
    boundaries::silent_without_login(state, &b, kind, scope).await?;
    boundaries::decline_keeps_approval(state, &mut next, &b, kind, scope).await?;
    boundaries::parent_key_isolation(state, &a, &b, &tokens_a, kind).await?;
    let silent = push(state, &b, kind, Some("none"), scope).await?;
    let silent = next.request(state, &silent.uri, None).await?;
    assert!(
        issued_code(&silent, &state.issuer).is_ok(),
        "valid silent approval"
    );
    if kind == GrantKind::OidcOffline {
        let sid = next
            .cookies
            .get("aegaeon_auth_session")
            .ok_or("authenticated browser")?
            .clone();
        let narrower = push(state, &b, kind, Some("none"), "openid offline_access").await?;
        let result = next.request(state, &narrower.uri, None).await?;
        let (status, tokens) =
            redeem(state, &b, &narrower, &issued_code(&result, &state.issuer)?).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!tokens["scope"]
            .as_str()
            .unwrap_or("")
            .split(' ')
            .any(|s| s == "email"));
        let wider = push(
            state,
            &b,
            kind,
            Some("none"),
            "openid offline_access email profile",
        )
        .await?;
        super::scope_errors::authorize_error(state, &sid, &wider.uri, "consent_required").await?;
    }
    if kind == GrantKind::OrganizationOffline {
        boundaries::organization_still_requires_selection(state, &mut next, &b, scope).await?;
        boundaries::multiple_organizations(f, state, &mut next, &b, scope).await?;
    }
    let explicit = push(state, &a, kind, Some("consent"), scope).await?;
    let once = next.request(state, &explicit.uri, None).await?;
    assert!(once.body.contains("name=\"remember\""), "explicit consent");
    let one = next
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("decision", "approve"),
                ("transaction", transaction(&once.body)?),
            ]),
        )
        .await?;
    let (status, once) = redeem(state, &a, &explicit, &issued_code(&one, &state.issuer)?).await?;
    assert_eq!(status, StatusCode::OK);
    let audience = crate::resource_audience::organizations(&state.issuer);
    let child = match kind {
        GrantKind::OidcOffline => {
            for method in [Method::GET, Method::POST] {
                let (status, info) = userinfo(state, &b, access, method.clone()).await?;
                assert_eq!(status, StatusCode::OK, "UserInfo error {}", info["error"]);
                assert_eq!(info["sub"], subject);
                assert!(userinfo(state, &a, access, method)
                    .await?
                    .0
                    .is_client_error());
            }
            boundaries::userinfo_when_approval_store_is_unavailable(
                state,
                &b,
                access,
                dep.approval_id.ok_or("saved approval ID")?,
            )
            .await?;
            None
        }
        GrantKind::OrganizationOffline => {
            assert!(exchange(state, &a, access, &audience)
                .await?
                .0
                .is_client_error());
            let (status, exchanged) = exchange(state, &b, access, &audience).await?;
            assert_eq!(
                status,
                StatusCode::OK,
                "exchange error {}",
                exchanged["error"]
            );
            let token = exchanged["access_token"]
                .as_str()
                .ok_or("child token")?
                .to_owned();
            assert_eq!(context(state, &b, &token).await?, StatusCode::OK);
            assert!(context(state, &a, &token).await?.is_client_error());
            inspect(state, &token, RS, true).await?;
            Some(token)
        }
    };
    let pending = push(state, &b, kind, None, scope).await?;
    let pending_code = next.request(state, &pending.uri, None).await?;
    let pending_code = issued_code(&pending_code, &state.issuer)?;
    let grant = dep.approval_id.ok_or("approval ID")?;
    let path = format!("/auth/permissions/{grant}");
    let confirm = next.request(state, &path, None).await?;
    assert_eq!(confirm.status, StatusCode::OK);
    let token = crate::web::authorization_consent_tests::reauthentication::field(
        &confirm.body,
        "csrf_token",
    )?;
    let confirmation = crate::web::authorization_consent_tests::reauthentication::field(
        &confirm.body,
        "confirmation",
    )?;
    let revoked = next
        .request(
            state,
            &path,
            Some(vec![
                ("csrf_token", &token),
                ("confirmation", &confirmation),
            ]),
        )
        .await?;
    assert_eq!(revoked.status, StatusCode::OK);
    let sid = next
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("authenticated browser")?;
    let after = push(state, &b, kind, Some("none"), scope).await?;
    super::scope_errors::authorize_error(state, sid, &after.uri, "consent_required").await?;
    assert!(redeem(state, &b, &pending, &pending_code)
        .await?
        .0
        .is_client_error());
    if let Some(token) = child {
        assert!(exchange(state, &b, access, &audience)
            .await?
            .0
            .is_client_error());
        assert_eq!(context(state, &b, &token).await?, StatusCode::UNAUTHORIZED);
        inspect(state, &token, RS, false).await?;
    } else {
        for method in [Method::GET, Method::POST] {
            let (status, body) = userinfo(state, &b, access, method).await?;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(body["error"], "invalid_token");
        }
    }
    let rotated = rotated["refresh_token"].as_str().ok_or("rotated token")?;
    assert!(refresh(state, &b, rotated).await?.0.is_client_error());
    let (status, once) = refresh(
        state,
        &a,
        once["refresh_token"]
            .as_str()
            .ok_or("one-time refresh token")?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    boundaries::capacity_and_policy_withdrawal(
        state,
        &mut next,
        &a,
        kind,
        scope,
        &dep,
        once["refresh_token"]
            .as_str()
            .ok_or("rotated one-time token")?,
    )
    .await?;
    Ok(())
}

async fn run(kind: GrantKind) -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = prepare(&f, kind, 300).await?;
    let result = fixture::in_epoch(&state, Box::pin(roundtrip(&f, &state, kind))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_rotates_sender_for_ordinary_userinfo() -> TestResult {
    run(GrantKind::OidcOffline).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_rotates_sender_for_selected_organization() -> TestResult {
    run(GrantKind::OrganizationOffline).await
}
