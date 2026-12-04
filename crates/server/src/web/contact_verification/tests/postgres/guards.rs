use super::*;

pub(super) async fn cases(state: &AppState, admin: &PgPool) -> TestResult {
    let account = account(state).await?;
    let (token, id) = form(state, &account.sid, Action::Begin, None).await?;
    let id_text = id.to_string();
    let fields = [
        ("operation", id_text.as_str()),
        ("password", account.password.as_str()),
        ("csrf_token", token.as_str()),
        ("address", "first@example.test"),
    ];
    for foreign in [None, Some("null"), Some("https://foreign.example")] {
        assert_eq!(
            request(
                state,
                "POST",
                Action::Begin.path(),
                &form_cookie(&account.sid, Action::Begin, &token),
                foreign,
                &fields
            )
            .await?
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut duplicate = fields.to_vec();
    duplicate.push(("password", "other"));
    assert_eq!(
        request(
            state,
            "POST",
            Action::Begin.path(),
            &form_cookie(&account.sid, Action::Begin, &token),
            Some(&origin(state)?),
            &duplicate
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            state,
            "POST",
            "/auth/contact?proof=secret",
            &form_cookie(&account.sid, Action::Begin, &token),
            Some(&origin(state)?),
            &fields
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );
    let mut wrong = fields;
    wrong[1] = ("password", "incorrect password");
    assert_eq!(
        request(
            state,
            "POST",
            Action::Begin.path(),
            &form_cookie(&account.sid, Action::Begin, &token),
            Some(&origin(state)?),
            &wrong
        )
        .await?
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            state,
            &account,
            Action::Begin,
            &token,
            id,
            "first@example.test"
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.contact_verifications WHERE end_user_id=$1",
    )
    .bind(account.authority.end_user_id())
    .fetch_one(admin)
    .await?;
    assert_eq!(count, 0, "refused forms must not issue proofs");

    let binding = binding(state, &account).await?;
    let token = csrf::create(state, &binding, Action::Begin)
        .await
        .map_err(|_| "csrf create")?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&form_cookie(&account.sid, Action::Begin, &token))?,
    );
    assert!(
        csrf::consume(state, &binding, Action::Verify, &headers, &token)
            .await
            .is_err()
    );
    let other = Account {
        sid: publish(state, &account.authority).await?,
        authority: account.authority.clone(),
        password: Zeroizing::new(account.password.to_string()),
    };
    let other_binding = super::binding(state, &other).await?;
    assert!(
        csrf::consume(state, &other_binding, Action::Begin, &headers, &token)
            .await
            .is_err()
    );
    let replacement = csrf::create(state, &binding, Action::Begin)
        .await
        .map_err(|_| "csrf replace")?;
    assert_ne!(replacement, token);
    assert!(
        csrf::consume(state, &binding, Action::Begin, &headers, &token)
            .await
            .is_err()
    );
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&form_cookie(&account.sid, Action::Begin, &replacement))?,
    );
    csrf::consume(state, &binding, Action::Begin, &headers, &replacement)
        .await
        .map_err(|_| "replacement csrf")?;
    assert!(
        csrf::consume(state, &binding, Action::Begin, &headers, &replacement)
            .await
            .is_err()
    );

    let token = csrf::create(state, &binding, Action::Status)
        .await
        .map_err(|_| "csrf expiry")?;
    let prefix = RuntimeStateNamespace::from_environment_id(state.environment_id)
        .flow_namespace("contact", "form");
    sqlx::query("UPDATE aegaeon.runtime_csrf_tokens SET expires_at=clock_timestamp()-interval '1 second' WHERE namespace=$1").bind(binding.form_namespace(&prefix,Action::Status.label())).execute(admin).await?;
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&form_cookie(&account.sid, Action::Status, &token))?,
    );
    assert!(
        csrf::consume(state, &binding, Action::Status, &headers, &token)
            .await
            .is_err()
    );

    // Ten attempts are durable across newly opened sessions and limiter objects.
    let limited = super::account(state).await?;
    for _ in 0..10 {
        assert_eq!(
            request(
                state,
                "HEAD",
                Action::Begin.path(),
                &session_cookie(&limited.sid),
                None,
                &[]
            )
            .await?
            .status(),
            StatusCode::OK
        );
    }
    let next_session = publish(state, &limited.authority).await?;
    assert_eq!(
        request(
            state,
            "GET",
            Action::Begin.path(),
            &session_cookie(&next_session),
            None,
            &[]
        )
        .await?
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Historical payloads without exact local authority cannot enter the form.
    let legacy = super::account(state).await?;
    sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET payload=(payload::jsonb-'local_authentication')::text WHERE token_digest=$1").bind(sha256_digest(legacy.sid.as_bytes()).as_slice()).execute(admin).await?;
    assert_eq!(
        request(
            state,
            "GET",
            Action::Begin.path(),
            &session_cookie(&legacy.sid),
            None,
            &[]
        )
        .await?
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut wrong_namespace = state.clone();
    wrong_namespace.browser_auth.auth_sessions =
        Arc::new(AuthSessionStore::postgres_for_contact_tests(
            state.db_pool.clone(),
            &RuntimeStateNamespace::from_environment_id(state.environment_id),
        ));
    let foreign = super::account(&wrong_namespace).await?;
    assert_eq!(
        request(
            &wrong_namespace,
            "GET",
            Action::Begin.path(),
            &session_cookie(&foreign.sid),
            None,
            &[]
        )
        .await?
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Artificial full retained storage exercises the real bounded SQL branch.
    let pattern = format!("{prefix}:%");
    sqlx::query("DELETE FROM aegaeon.runtime_csrf_tokens WHERE namespace LIKE $1")
        .bind(&pattern)
        .execute(admin)
        .await?;
    sqlx::query("INSERT INTO aegaeon.runtime_csrf_tokens(namespace,token_digest,expires_at) SELECT $1||':fixture:'||i,decode(repeat('aa',32),'hex'),clock_timestamp()+interval '1 hour' FROM generate_series(1,1024) i").bind(&prefix).execute(admin).await?;
    let refused = csrf::create(state, &binding, Action::Begin)
        .await
        .err()
        .ok_or("capacity accepted")?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    sqlx::query("DELETE FROM aegaeon.runtime_csrf_tokens WHERE namespace=$1")
        .bind(format!("{prefix}:fixture:1"))
        .execute(admin)
        .await?;
    csrf::create(state, &binding, Action::Begin)
        .await
        .map_err(|_| "capacity recovery")?;
    csrf::create(state, &binding, Action::Begin)
        .await
        .map_err(|_| "full replacement")?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.runtime_csrf_tokens WHERE namespace LIKE $1",
    )
    .bind(&pattern)
    .fetch_one(admin)
    .await?;
    assert_eq!(count, 1024);
    sqlx::query("DELETE FROM aegaeon.runtime_csrf_tokens WHERE namespace LIKE $1")
        .bind(&pattern)
        .execute(admin)
        .await?;
    println!("contact browser guards: Origin, strict forms, password, one-shot/session/action CSRF, expiry, durable budget, legacy/generation refusal, 1024-slot cap passed");
    Ok(())
}

pub(super) async fn stronger_policy(state: &AppState, admin: &PgPool) -> TestResult {
    let account = account(state).await?;
    let original:serde_json::Value=sqlx::query_scalar("SELECT configuration_document FROM aegaeon.configuration_versions WHERE environment_id=$1 AND status='ACTIVE'").bind(state.environment_id).fetch_one(admin).await?;
    let mut stronger = original.clone();
    stronger["policy"]["defaultAcr"] = serde_json::json!("urn:example:mfa");
    stronger["policy"]["localPasswordAcr"] = serde_json::json!("urn:example:password");
    stronger["policy"]["acrValuesSupported"] =
        serde_json::json!(["urn:example:mfa", "urn:example:password"]);
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$1 WHERE environment_id=$2 AND status='ACTIVE'").bind(stronger).bind(state.environment_id).execute(admin).await?;
    assert!(
        verification::browser_policy(&state.db_pool, state.environment_id, &state.issuer)
            .await
            .is_err()
    );
    let response = request(
        state,
        "GET",
        Action::Begin.path(),
        &session_cookie(&account.sid),
        None,
        &[],
    )
    .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(state.runtime_restart.is_requested());
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$1 WHERE environment_id=$2 AND status='ACTIVE'").bind(original).bind(state.environment_id).execute(admin).await?;
    assert_eq!(
        request(
            state,
            "GET",
            Action::Begin.path(),
            &session_cookie(&account.sid),
            None,
            &[]
        )
        .await?
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Restoring policy bytes cannot clear the existing restart barrier.
    assert!(
        verification::browser_policy(&state.db_pool, state.environment_id, &state.issuer)
            .await
            .is_ok()
    );
    assert!(state.runtime_restart.is_requested());
    println!("contact browser stronger policy: actual policy read refused, HTTP restart barrier persists after restoring bytes");
    Ok(())
}
