use super::*;
use crate::config::RuntimeStateNamespace;
use crate::local_credentials::{authenticate_local_user, hash_password, LocalCredentialAuthority};
use crate::organizations::{
    lifecycle::{Limits, Runtime, Selection},
    notification_envelope::PrivateKeyRing,
    request_work::CapacityClass,
};
use crate::web::{
    auth_session::{AuthSessionStore, AuthSessionTimes, SessionAuthentication},
    test_support::{
        setup_test_environment, test_admin_pool, test_app_state_from_owned_pool, test_pg_pool,
    },
};
use aegaeon_crypto::hash::sha256_digest;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;
use tower::ServiceExt;
use zeroize::Zeroizing;

mod containment;
mod delivery;
mod guards;
mod races;

struct Account {
    authority: LocalCredentialAuthority,
    password: Zeroizing<String>,
    sid: String,
}

async fn account(state: &AppState) -> TestResult<Account> {
    let user = Uuid::new_v4();
    let password = Zeroizing::new(Uuid::new_v4().to_string());
    let hash = Zeroizing::new(hash_password(&password)?);
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(state.environment_id)
    .bind(user.to_string())
    .execute(&state.db_pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')").bind(user).bind(hash.as_str()).execute(&state.db_pool).await?;
    let authority =
        authenticate_local_user(&state.db_pool, &state.issuer, &user.to_string(), &password)
            .await?
            .ok_or("login")?
            .authority;
    let sid = publish(state, &authority).await?;
    Ok(Account {
        authority,
        password,
        sid,
    })
}

async fn publish(state: &AppState, authority: &LocalCredentialAuthority) -> TestResult<String> {
    let (_, acr) =
        verification::browser_policy(&state.db_pool, state.environment_id, &state.issuer).await?;
    state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            authority.subject().into(),
            AuthSessionTimes::local(crate::util::now_unix_epoch_secs()?),
            SessionAuthentication {
                local: Some(authority.clone()),
                acr,
                ..Default::default()
            },
        )
        .await?
        .ok_or_else(|| "session".into())
}

async fn request(
    state: &AppState,
    method: &str,
    path: &str,
    cookie: &str,
    origin: Option<&str>,
    fields: &[(&str, &str)],
) -> TestResult<Response> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie);
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    if method == "POST" {
        request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let mut request = request.body(Body::from(body))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 43129))));
    Ok(crate::web::router::build_router(state.clone())
        .oneshot(request)
        .await?)
}

fn session_cookie(sid: &str) -> String {
    format!("{}={sid}", crate::web::AUTH_SESSION_COOKIE_NAME)
}
fn form_cookie(sid: &str, action: Action, token: &str) -> String {
    format!("{}; {}={token}", session_cookie(sid), action.csrf_cookie())
}
fn origin(state: &AppState) -> Result<String, url::ParseError> {
    Ok(url::Url::parse(&state.issuer)?
        .origin()
        .ascii_serialization())
}
async fn form(
    state: &AppState,
    sid: &str,
    action: Action,
    id: Option<Uuid>,
) -> TestResult<(String, Uuid)> {
    let path = id.map_or_else(
        || action.path().into(),
        |id| format!("{}?operation={id}", action.path()),
    );
    let response = request(state, "GET", &path, &session_cookie(sid), None, &[]).await?;
    assert_eq!(response.status(), StatusCode::OK, "form status");
    let cookie = response.headers()[header::SET_COOKIE].to_str()?;
    let (name, token) = cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .ok_or("cookie")?;
    assert_eq!(name, action.csrf_cookie());
    let token = token.to_owned();
    let html = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await?
            .to_vec(),
    )?;
    assert!(html.contains(&format!(r#"name="csrf_token" value="{token}""#)));
    let operation = html
        .split("name=\"operation\" value=\"")
        .nth(1)
        .and_then(|tail| tail.split('"').next())
        .ok_or("operation")?;
    Ok((token, Uuid::parse_str(operation)?))
}
async fn post(
    state: &AppState,
    account: &Account,
    action: Action,
    csrf: &str,
    id: Uuid,
    value: &str,
) -> TestResult<Response> {
    let cookies = form_cookie(&account.sid, action, csrf);
    post_with_cookies(state, account, action, csrf, id, value, &cookies).await
}

async fn post_with_cookies(
    state: &AppState,
    account: &Account,
    action: Action,
    csrf: &str,
    id: Uuid,
    value: &str,
    cookies: &str,
) -> TestResult<Response> {
    let id = id.to_string();
    let mut fields = vec![
        ("operation", id.as_str()),
        ("password", account.password.as_str()),
        ("csrf_token", csrf),
    ];
    if action == Action::Begin {
        fields.push(("address", value));
    }
    if action == Action::Verify {
        fields.push(("proof", value));
    }
    request(
        state,
        "POST",
        action.path(),
        cookies,
        Some(&origin(state)?),
        &fields,
    )
    .await
}

async fn binding(state: &AppState, account: &Account) -> TestResult<BrowserBinding> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&session_cookie(&account.sid))?,
    );
    Ok(browser(state, &headers)
        .await
        .map_err(|_| "browser binding")?
        .binding)
}

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and checked generation supplier"]
async fn pg_contact_browser_forms_session_locks_and_durable_budgets() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let result = exercise(&pool, &admin, false).await;
    admin.close().await;
    pool.close().await;
    result
}

#[tokio::test]
#[ignore = "requires PostgreSQL and Redis for contact admission with non-SQL session storage"]
async fn shared_redis_contact_rechecks_local_factors_and_cutoff() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let result = exercise(&pool, &admin, true).await;
    admin.close().await;
    pool.close().await;
    result
}

async fn exercise(pool: &PgPool, admin: &PgPool, non_sql: bool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    let previous: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT deployment_id,generation FROM aegaeon_lifecycle.current")
            .fetch_optional(admin)
            .await?;
    let selection = Selection::new(previous.map_or_else(Uuid::new_v4, |v| v.0), Uuid::new_v4())?;
    sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,$2,$3,$4)")
        .bind(selection.deployment_id())
        .bind(previous.map(|v| v.1))
        .bind(selection.generation())
        .bind(Uuid::new_v4())
        .execute(admin)
        .await?;
    let ring = verification::configure_browser_test(admin, &env, selection).await?;
    let runtime = Runtime::checked(
        selection,
        PgPoolOptions::new()
            .max_connections(6)
            .acquire_timeout(Duration::from_secs(5)),
        pool.connect_options().as_ref().clone(),
        vec![(env.environment_id, env.issuer_url.clone())],
        Limits {
            ordinary: 8,
            revocation: 1,
            snapshot: 1,
        },
    )
    .await?;
    let selected_pool = runtime.pool().clone();
    // Application construction is startup work. Requests, password checks and
    // contact mutations below run inside the actual checked Runtime owner.
    let mut state = match test_app_state_from_owned_pool(selected_pool.clone(), &env).await {
        Ok(state) => state,
        Err(error) => {
            runtime.close().await;
            return Err(error);
        }
    };
    let namespace =
        RuntimeStateNamespace::from_generation(env.environment_id, selection.generation());
    state.browser_auth.auth_sessions = Arc::new(AuthSessionStore::postgres_for_contact_tests(
        selected_pool,
        &namespace,
    ));
    let admin = admin.clone();
    let adapter = crate::organizations::invitations::transport::fixture::Fixture::new(
        204,
        Vec::new(),
        Duration::ZERO,
        false,
    )?;
    let received = adapter.received.clone();
    let result = runtime
        .start(
            Some(env.environment_id),
            CapacityClass::Ordinary,
            move || async move {
                if non_sql {
                    return containment::non_sql_sessions(&state, &admin, &namespace)
                        .await
                        .map_err(|e| e.to_string());
                }
                cases(&state, &admin, selection, &ring, &received)
                    .await
                    .map_err(|e| e.to_string())
            },
        )?
        .result()
        .await?;
    runtime.close().await;
    result.map_err(Into::into)
}

async fn cases(
    state: &AppState,
    admin: &PgPool,
    selection: Selection,
    ring: &PrivateKeyRing,
    received: &std::sync::Mutex<Vec<serde_json::Value>>,
) -> TestResult {
    let pool = &state.db_pool;
    let account = account(state).await?;
    let (csrf, id) = form(state, &account.sid, Action::Begin, None).await?;
    let response = post(
        state,
        &account,
        Action::Begin,
        &csrf,
        id,
        "Owner+Case@example.test",
    )
    .await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let proof = delivery::receive_proof(state, ring, id, received).await?;
    let (verify_token, _) = form(state, &account.sid, Action::Verify, Some(id)).await?;
    let (status_token, _) = form(state, &account.sid, Action::Status, Some(id)).await?;
    // The second tab adds its cookie to the same browser before either form is submitted.
    let cookies = format!(
        "{}; {}={status_token}",
        form_cookie(&account.sid, Action::Verify, &verify_token),
        Action::Status.csrf_cookie()
    );
    let response = post_with_cookies(
        state,
        &account,
        Action::Verify,
        &verify_token,
        id,
        &proof,
        &cookies,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    delivery::receive_notice(state, ring, received).await?;
    let address: String = sqlx::query_scalar(
        "SELECT address FROM aegaeon.verified_contacts WHERE end_user_id=$1 AND revoked_at IS NULL",
    )
    .bind(account.authority.end_user_id())
    .fetch_one(pool)
    .await?;
    assert_eq!(address, "Owner+Case@example.test");
    let response = post_with_cookies(
        state,
        &account,
        Action::Status,
        &status_token,
        id,
        "",
        &cookies,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await?
            .to_vec(),
    )?;
    assert!(body.contains("recorded as completed"));
    // CSRF consumption and proof consumption are independently one-shot.
    assert_eq!(
        post(state, &account, Action::Status, &status_token, id, "")
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let (csrf, _) = form(state, &account.sid, Action::Verify, Some(id)).await?;
    assert_eq!(
        post(state, &account, Action::Verify, &csrf, id, &proof)
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    guards::cases(state, admin).await?;
    races::cases(state, admin, selection, ring).await?;
    containment::account_cutoff(state, selection, ring).await?;
    guards::stronger_policy(state, admin).await?;
    Ok(())
}
