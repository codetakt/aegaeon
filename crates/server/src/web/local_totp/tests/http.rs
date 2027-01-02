//! Follow mounted native forms against the real catalog and shared stores.
use crate::web::auth_session::{AuthSessionTimes, SessionAuthentication};
use crate::web::authorization_consent_tests::reauthentication::field;
use crate::web::test_support::{
    seed_oidc_configuration, setup_test_environment, test_app_state, test_pg_pool, TestResult,
};
use crate::web::{AppState, AuthSessionStore};
use aegaeon_pure::local_auth::{authority::LocalFactorKind, policy::LocalAuthProfile};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    Extension,
};
use http::{header, HeaderMap, Request, StatusCode};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tower::ServiceExt;
use uuid::Uuid;
mod interruptions;
mod lifecycle;
mod round2;
mod tokens;
mod transaction_failures;

fn password() -> &'static str {
    static PASSWORD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PASSWORD.get_or_init(|| Uuid::new_v4().to_string()).as_str()
}
const PASSWORD_ACR: &str = "urn:test:acr:password";
const TOTP_ACR: &str = "urn:test:acr:totp";
const SESSION: &str = "aegaeon_auth_session";

#[derive(Clone, Default)]
struct Browser(BTreeMap<String, String>);
struct Page {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Browser {
    async fn request(
        &mut self,
        state: &AppState,
        uri: &str,
        form: Option<Vec<(&str, &str)>>,
        origin: Option<&str>,
    ) -> TestResult<Page> {
        let mut request = if form.is_some() {
            Request::post(uri)
        } else {
            Request::get(uri)
        };
        request = request.header(
            header::COOKIE,
            self.0
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        );
        let body = if let Some(form) = form {
            request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            serde_urlencoded::to_string(form)?
        } else {
            String::new()
        };
        let app = crate::web::router::build_router(state.clone()).layer(Extension(ConnectInfo(
            SocketAddr::from(([127, 0, 0, 1], 12345)),
        )));
        let response = app.oneshot(request.body(Body::from(body))?).await?;
        for value in response.headers().get_all(header::SET_COOKIE) {
            let (name, value) = value
                .to_str()?
                .split(';')
                .next()
                .ok_or("cookie missing")?
                .split_once('=')
                .ok_or("cookie malformed")?;
            if value.is_empty() {
                self.0.remove(name);
            } else {
                self.0.insert(name.into(), value.into());
            }
        }
        Ok(Page {
            status: response.status(),
            headers: response.headers().clone(),
            body: String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?,
        })
    }

    async fn post(
        &mut self,
        state: &AppState,
        uri: &str,
        form: Vec<(&str, &str)>,
    ) -> TestResult<Page> {
        self.request(state, uri, Some(form), Some(state.issuer.as_str()))
            .await
    }
}

fn private_html(page: &Page) -> TestResult {
    assert_eq!(
        page.headers
            .get(header::CACHE_CONTROL)
            .ok_or("cache header")?,
        "no-store"
    );
    assert_eq!(
        page.headers.get(header::PRAGMA).ok_or("pragma")?,
        "no-cache"
    );
    let csp = page
        .headers
        .get(header::CONTENT_SECURITY_POLICY)
        .ok_or("CSP")?
        .to_str()?;
    assert!(csp.contains("script-src 'none'"));
    assert!(csp.contains("form-action 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    if page.body.contains("<form method=\"post\"") {
        assert_eq!(page.headers[header::REFERRER_POLICY], "same-origin");
    }
    assert!(!page.body.contains("<script"));
    assert!(!page.body.contains("otpauth:"));
    Ok(())
}

async fn fixture() -> TestResult<(AppState, sqlx::PgPool, Uuid, String)> {
    configured_fixture(false).await
}

async fn configured_fixture(
    enable_webauthn: bool,
) -> TestResult<(AppState, sqlx::PgPool, Uuid, String)> {
    use crate::policy::local_authentication::{
        LocalAuthenticationPolicy, LocalAuthenticationProfileRule,
    };
    let pool = test_pg_pool()
        .await?
        .ok_or("isolated PostgreSQL required")?;
    let env = setup_test_environment(&pool).await?;
    let mut local = LocalAuthenticationPolicy::default();
    local.profiles.password_only.acr = Some(PASSWORD_ACR.into());
    local.profiles.password_plus_totp = LocalAuthenticationProfileRule {
        enabled: true,
        acr: Some(TOTP_ACR.into()),
    };
    local.recovery.acknowledge_no_recovery_path = true;
    let mut acrs = vec![PASSWORD_ACR.into(), TOTP_ACR.into()];
    if enable_webauthn {
        let key_acr = "urn:test:acr:security-key";
        acrs.push(key_acr.into());
        local.profiles.password_plus_security_key = LocalAuthenticationProfileRule {
            enabled: true,
            acr: Some(key_acr.into()),
        };
    }
    let policy = crate::management::types::PolicyDocument {
        local_authentication: Some(local),
        local_password_acr: Some(PASSWORD_ACR.into()),
        acr_values_supported: acrs,
        ..Default::default()
    };
    seed_oidc_configuration(&pool, &env, policy.clone(), "native-totp").await?;
    crate::web::test_support::seed_local_auth_projection(&pool, env.environment_id, &policy)
        .await?;
    let mut state = test_app_state(pool.clone(), &env).await?;
    if enable_webauthn {
        use crate::web::{
            local_webauthn::WebAuthnCeremonyKeys,
            management::local_auth_trust::replica::LocalAuthTrustReplica,
        };
        state.management.local_auth_runtime_policy = Some(Arc::new(policy));
        state.management.local_auth_trust_replica =
            Some(Arc::new(LocalAuthTrustReplica::new("totp-test")));
        state.device.webauthn_keys =
            Some(Arc::new(WebAuthnCeremonyKeys::fixture_for(&pool).await?));
        state.validate_subject_namespace().await?;
    }
    state.device.totp_keys = Some(Arc::new(super::super::TotpKeys::fixture()));
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id);
    state.browser_auth.auth_sessions = Arc::new(AuthSessionStore::from_postgres(
        &crate::management::types::PolicyDocument::default(),
        state.db_pool.clone(),
        &namespace,
    )?);
    state.device.local_login_rate_limiter =
        Arc::new(crate::device_authz::VerificationRateLimiter::from_postgres(
            state.db_pool.clone(),
            &namespace,
            "native-totp",
        ));
    state.device.local_auth_csrf_store =
        Arc::new(crate::device_authz::CsrfTokenStore::from_postgres(
            state.db_pool.clone(),
            &namespace,
            "local-auth",
        ));
    let user = Uuid::new_v4();
    let subject = format!("totp-user-{user}");
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env.environment_id)
    .bind(&subject)
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash) VALUES($1,$2)")
        .bind(user).bind(crate::local_credentials::hash_password(password())?).execute(&pool).await?;
    Ok((state, pool, user, subject))
}

async fn ambient_session(state: &AppState, subject: &str) -> TestResult<String> {
    let user = crate::local_credentials::authenticate_local_user(
        &state.db_pool,
        &state.issuer,
        subject,
        password(),
    )
    .await?
    .ok_or("password fixture")?;
    Ok(state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            subject.to_owned(),
            AuthSessionTimes::local(crate::web::now_epoch_secs()?),
            SessionAuthentication {
                acr: Some(PASSWORD_ACR.into()),
                amr: Some(user.authority.amr_strings()),
                local: Some(user.authority),
                ..Default::default()
            },
        )
        .await?
        .ok_or("ambient session")?)
}

async fn start_management(
    state: &AppState,
    browser: &mut Browser,
    subject: &str,
) -> TestResult<Page> {
    let begin = browser.request(state, "/auth/totp", None, None).await?;
    assert_eq!(begin.status, StatusCode::OK);
    private_html(&begin)?;
    assert!(begin.body.contains("action=\"/auth/totp/start\""));
    let csrf = field(&begin.body, "csrf_token")?;
    let form = vec![
        ("identifier", subject),
        ("password", password()),
        ("csrf_token", csrf.as_str()),
    ];
    let before = browser.clone();
    for origin in [None, Some("https://other.example")] {
        assert_eq!(
            before
                .clone()
                .request(state, "/auth/totp/start", Some(form.clone()), origin)
                .await?
                .status,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        before
            .clone()
            .post(
                state,
                "/auth/totp/start",
                vec![
                    ("identifier", subject),
                    ("password", password()),
                    ("csrf_token", "invalid")
                ]
            )
            .await?
            .status,
        StatusCode::BAD_REQUEST
    );
    let manage = browser
        .post(state, "/auth/totp/start", form.clone())
        .await?;
    assert_eq!(manage.status, StatusCode::OK);
    private_html(&manage)?;
    assert!(manage.body.contains("action=\"/auth/totp/enroll\""));
    assert!(!manage.body.contains("<code"));
    assert_eq!(
        before
            .clone()
            .post(state, "/auth/totp/start", form)
            .await?
            .status,
        StatusCode::BAD_REQUEST
    );
    Ok(manage)
}

fn decode_seed(html: &str) -> TestResult<Vec<u8>> {
    decode_seed_with_length(html, 32)
}

fn decode_seed_with_length(html: &str, expected: usize) -> TestResult<Vec<u8>> {
    let raw = html
        .split("<code dir=\"ltr\">")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .ok_or("manual key")?;
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut seed = Vec::new();
    for byte in raw.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err("invalid base32".into()),
        };
        bits = (bits << 5) | u32::from(digit);
        count += 5;
        if count >= 8 {
            count -= 8;
            seed.push(u8::try_from((bits >> count) & 255)?);
            bits &= (1 << count) - 1;
        }
    }
    assert_eq!(seed.len(), expected);
    Ok(seed)
}

fn code(seed: &[u8], step: u64) -> TestResult<String> {
    let tag = aegaeon_crypto::mac::TotpKey::new(seed)
        .ok_or("TOTP key")?
        .tag(step);
    Ok(format!(
        "{:06}",
        aegaeon_pure::local_auth::totp::truncate_six(&tag).ok_or("TOTP tag")?
    ))
}

async fn enroll(
    state: &AppState,
    pool: &sqlx::PgPool,
    user: Uuid,
    browser: &mut Browser,
    manage: Page,
) -> TestResult<(Vec<u8>, u64)> {
    let csrf = field(&manage.body, "csrf_token")?;
    let setup = browser
        .post(
            state,
            "/auth/totp/enroll",
            vec![("csrf_token", &csrf), ("algorithm", "SHA256")],
        )
        .await?;
    assert_eq!(setup.status, StatusCode::OK);
    private_html(&setup)?;
    assert!(setup.body.contains("HMAC-SHA-256"));
    let seed = decode_seed(&setup.body)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(count, 0, "displaying a setup key must not enroll a factor");
    let step = crate::web::now_epoch_secs()? / 30;
    let digits = code(&seed, step)?;
    let csrf = field(&setup.body, "csrf_token")?;
    let before = browser.clone();
    let form = vec![("csrf_token", csrf.as_str()), ("code", digits.as_str())];
    let confirmed = browser
        .post(state, "/auth/totp/confirm", form.clone())
        .await?;
    assert_eq!(confirmed.status, StatusCode::OK);
    private_html(&confirmed)?;
    assert!(!confirmed.body.contains("<code"));
    assert_eq!(
        before
            .clone()
            .post(state, "/auth/totp/confirm", form)
            .await?
            .status,
        StatusCode::BAD_REQUEST
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1 AND revoked_at IS NULL").bind(user).fetch_one(pool).await?;
    assert_eq!(count, 1);
    let floor: i64 = sqlx::query_scalar(
        "SELECT last_accepted_step FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(u64::try_from(floor)?, step);
    Ok((seed, step))
}

async fn sign_in(state: &AppState, subject: &str, seed: &[u8], floor: u64) -> TestResult {
    let mut browser = Browser::default();
    let query = serde_urlencoded::to_string([("acr", TOTP_ACR)])?;
    let begin = browser
        .request(state, &format!("/auth/login?{query}"), None, None)
        .await?;
    assert_eq!(begin.status, StatusCode::OK);
    let csrf = field(&begin.body, "csrf_token")?;
    let verify = browser
        .post(
            state,
            "/auth/login",
            vec![
                ("identifier", subject),
                ("password", password()),
                ("csrf_token", &csrf),
                ("acr", TOTP_ACR),
            ],
        )
        .await?;
    assert_eq!(verify.status, StatusCode::OK);
    assert!(verify.body.contains("action=\"/auth/totp/verify\""));
    assert!(
        !browser.0.contains_key(SESSION),
        "password alone must not publish a session"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let csrf = field(&verify.body, "csrf_token")?;
    let old = code(seed, floor)?;
    let rejected = browser
        .post(
            state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &old)],
        )
        .await?;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);
    assert!(!browser.0.contains_key(SESSION));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let csrf = field(&rejected.body, "csrf_token")?;
    let next = code(seed, (floor + 1).max(crate::web::now_epoch_secs()? / 30))?;
    let success = browser
        .post(
            state,
            "/auth/totp/verify",
            vec![("csrf_token", &csrf), ("code", &next)],
        )
        .await?;
    assert_eq!(success.status, StatusCode::OK);
    private_html(&success)?;
    let sid = browser
        .0
        .get(SESSION)
        .ok_or("verified login session cookie")?;
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.clone())
        .await?
        .ok_or("PostgreSQL session")?;
    assert_eq!(session.acr.as_deref(), Some(TOTP_ACR));
    assert_eq!(
        session.amr,
        Some(vec!["pwd".into(), "otp".into(), "mfa".into()])
    );
    let authority = session
        .local_authentication
        .as_ref()
        .ok_or("bound local authority")?;
    assert_eq!(
        authority.achieved_profile(),
        LocalAuthProfile::PasswordPlusTotp
    );
    assert_eq!(
        authority.factor_kinds(),
        vec![LocalFactorKind::Password, LocalFactorKind::Totp]
    );
    tokens::assert_session_id_token(state, sid, &session).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_enrollment_and_sign_in_are_bound_and_nonreplayable(
) -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let sid = ambient_session(&state, &subject).await?;
    let original = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.clone())
        .await?
        .ok_or("initial session")?;
    let mut browser = Browser::default();
    browser.0.insert(SESSION.into(), sid.clone());
    let manage = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, manage).await?;
    assert_eq!(
        browser.0.get(SESSION),
        Some(&sid),
        "self-service confirmation must preserve the enrolling session"
    );
    let after = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid)
        .await?
        .ok_or("preserved session")?;
    assert_eq!(after, original);
    sign_in(&state, &subject, &seed, floor).await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_refuses_phishing_resistant_policy() -> TestResult {
    let (mut state, pool, _, subject) = fixture().await?;
    let cfg = Arc::make_mut(&mut state.cfg);
    cfg.acr_values_supported = vec!["urn:test:acr:passkey".into()];
    cfg.local_auth_policy.require_phishing_resistant = true;
    cfg.local_auth_policy.password_only = Default::default();
    cfg.local_auth_policy.password_plus_totp = Default::default();
    cfg.local_auth_policy.passkey_uv =
        aegaeon_pure::local_auth::policy::ProfileConfig::enabled_with_acr("urn:test:acr:passkey");
    assert!(cfg
        .local_auth_policy
        .validate(&["urn:test:acr:passkey".into()])
        .is_ok());
    state.validate_subject_namespace().await?;
    let mut browser = Browser::default();
    assert_eq!(
        browser
            .request(&state, "/auth/totp", None, None)
            .await?
            .status,
        StatusCode::NOT_FOUND
    );
    let response = browser
        .post(&state, "/auth/totp/start", vec![("csrf_token", "invalid")])
        .await?;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(!response.body.contains("<code"));
    assert!(!browser.0.contains_key(SESSION));
    let user = crate::local_credentials::authenticate_local_user(
        &state.db_pool,
        &state.issuer,
        &subject,
        password(),
    )
    .await?
    .ok_or("primary")?;
    let submission = crate::web::local_auth::submission::LocalLoginSubmission {
        return_to: None,
        requested_acr: Some("urn:test:acr:passkey".into()),
        identifier: subject,
        password: String::new(),
        csrf_token: Uuid::new_v4().to_string(),
    };
    assert!(
        crate::web::local_totp::begin_login(&state, &HeaderMap::new(), &submission, &user)
            .await
            .is_none()
    );
    assert!(crate::web::local_password_session_acr_with_policy(
        &state.cfg.effective_local_auth_policy(),
        submission.requested_acr.as_deref()
    )
    .is_err());
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_rejects_malformed_runtime_policy() -> TestResult {
    let (mut state, pool, _, _) = fixture().await?;
    state.validate_subject_namespace().await?;
    Arc::make_mut(&mut state.cfg).local_auth_policy.totp.digits = 8;
    assert!(!crate::web::local_totp::can_complete(&state, None));
    assert!(!crate::web::local_totp::support::first_enrollment_allowed(
        &state
    ));
    let mut browser = Browser::default();
    assert_eq!(
        browser
            .request(&state, "/auth/totp", None, None)
            .await?
            .status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        browser
            .post(&state, "/auth/totp/start", vec![("csrf_token", "invalid")])
            .await?
            .status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(!browser.0.contains_key(SESSION));
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_browser_forms_without_scripts() -> TestResult {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let (state, pool, user, subject) = fixture().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let service = crate::web::router::build_router(state.clone())
        .into_make_service_with_connect_info::<SocketAddr>();
    let server = tokio::spawn(async move { axum::serve(listener, service).await });
    let input = serde_json::to_vec(&serde_json::json!({
        "port":port,"origin":state.issuer.as_str(),"subject":subject,"password":password()
    }))?;
    let output = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let mut child = Command::new("node")
            .arg(
                if std::path::Path::new("crates/server/src/web/local_totp/browser.mjs").is_file() {
                    "crates/server/src/web/local_totp/browser.mjs"
                } else {
                    "src/web/local_totp/browser.mjs"
                },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&input)?;
        child.wait_with_output()
    })
    .await??;
    server.abort();
    let _ = server.await;
    assert!(
        output.status.success(),
        "Chromium native TOTP acceptance failed"
    );

    let enrolled: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE end_user_id=$1 AND revoked_at IS NULL")
        .bind(user).fetch_one(&pool).await?;
    assert_eq!(enrolled, 1);
    let sessions = state
        .browser_auth
        .auth_sessions
        .try_list_for_user_async(subject)
        .await?;
    assert_eq!(sessions.len(), 1);
    pool.close().await;
    Ok(())
}
