use super::*;

fn entry(site: &Site<'_>, csrf: String) -> Pending {
    Pending {
        step: Step::Entry,
        proof: None,
        started: site.now,
        primary_time: None,
        browser: Uuid::new_v4(),
        challenge: [0; 32],
        original: csrf.clone(),
        csrf,
        return_to: Some("/authorize?client_id=example".into()),
        acr: Some(DUAL.into()),
        configuration: site.version,
        trust_revision: None,
    }
}

fn set_cookie(headers: &mut HeaderMap, response: &Response) -> TestResult {
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(
            response.headers()[header::SET_COOKIE]
                .to_str()?
                .split(';')
                .next()
                .ok_or("cookie")?,
        )?,
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_retry_keeps_continuation_and_records_failure() -> TestResult {
    let f = fixture(false).await?;
    let site = Site::load(&f.state).unwrap();
    let p = entry(&site, site.csrf().await.unwrap());
    let mut headers = HeaderMap::new();
    let request_id = Uuid::new_v4().to_string();
    headers.insert(header::ORIGIN, HeaderValue::from_str(&site.origin)?);
    headers.insert("x-request-id", HeaderValue::from_str(&request_id)?);
    set_cookie(&mut headers, &p.send(&site, Response::default()).unwrap())?;
    let response = Box::pin(begin(
        &f.state,
        "127.0.0.1:8080".parse()?,
        &headers,
        Start {
            csrf_token: p.csrf.clone(),
            identifier: Some(f.subject.clone()),
            password: Some(Uuid::new_v4().to_string()),
            action: "security_key".into(),
        },
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    set_cookie(&mut headers, &response)?;
    let retry = Pending::receive(&site, &headers).unwrap();
    assert_eq!(retry.return_to, p.return_to);
    assert_eq!(retry.original, p.original);
    assert_eq!(retry.acr, p.acr);
    assert_ne!(retry.csrf, p.csrf);
    assert!(matches!(retry.step, Step::Entry));
    assert!(retry.validate(&site, &retry.csrf).await.is_ok());
    let html = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 131072)
            .await?
            .to_vec(),
    )?;
    assert!(html.contains("/auth/webauthn/start") && !html.contains("action=\"/auth/login\""));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.audit_events
        WHERE request_id=$1 AND event_type='auth.local.login.failed.v1' AND outcome='failure'",
    )
    .bind(request_id)
    .fetch_one(&f.pool)
    .await?;
    assert_eq!(count, 1);
    for lang in ["en", "ja"] {
        headers.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static(lang));
        let ui = f.state.presentation_for(&headers, None);
        let m = ui.messages();
        for (error, msg) in [
            (Error::Limited, m.local_too_many_attempts),
            (Error::Unavailable, m.local_login_unavailable),
            (
                Error::Factor(FactorError::Unavailable),
                m.local_login_unavailable,
            ),
        ] {
            let r = pages::failure(&f.state, &headers, &error);
            assert_eq!(r.status(), error.status());
            let html =
                String::from_utf8(axum::body::to_bytes(r.into_body(), 131072).await?.to_vec())?;
            assert!(html.contains(&crate::web::presentation::escape(msg)));
        }
    }
    f.pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_browser_without_optional_trust() -> TestResult {
    let mut f = fixture(false).await?;
    f.state.management.local_auth_trust_replica = None;
    assert!(f.state.local_auth_trust_inputs().await.is_err());
    let (ids, _) = browser_journey(&f).await?;
    assert_eq!(ids.len(), 2);
    let sessions = &f.state.browser_auth.auth_sessions;
    assert!(sessions.try_get_async(ids[0].clone()).await?.is_some());
    assert!(sessions.try_get_async(ids[1].clone()).await?.is_none());
    f.pool.close().await;
    Ok(())
}

pub(super) async fn check_management_proof(
    f: &Fixture,
    authority: Authority,
    auth_time: i64,
) -> TestResult {
    let site = Site::load(&f.state).unwrap();
    let inputs = f.state.local_auth_trust_inputs().await?;
    let mut p = entry(&site, site.csrf().await.unwrap());
    p.step = Step::Manage;
    p.primary_time = Some(auth_time);
    p.proof = Some(authority);
    p.trust_revision = Some(inputs.revision());
    assert!(store::list(&site, &p, Some(&inputs)).await.is_ok());
    // Keep the identical live credential, generation and bundle, but
    // withdraw the independent model qualification after authentication.
    let mut unqualified = WebAuthnCeremonyKeys::fixture_for(&f.pool).await?;
    unqualified.selection = site.keys.selection;
    let mut site = site;
    site.keys = &unqualified;
    assert!(matches!(
        store::list(&site, &p, Some(&inputs)).await,
        Err(Error::Factor(FactorError::Invalid))
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_current_locks_and_counts_usable_receipts() -> TestResult {
    let f = fixture(false).await?;
    let site = Site::load(&f.state).unwrap();
    let env = f.state.environment_id;
    let user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env)
    .bind(user.to_string())
    .execute(&f.pool)
    .await?;
    let acct = AccountFactors::new(f.pool.clone(), env, user);
    acct.webauthn_handle().await?;
    let first = insert_test_key(&f.pool, &acct, site.rp_hash(), false, site.now).await?;
    let second = insert_test_key(&f.pool, &acct, site.rp_hash(), false, site.now).await?;
    let admin = crate::web::test_support::test_admin_pool(&f.pool).await?;
    let revision:i64=sqlx::query_scalar("INSERT INTO aegaeon.environment_local_auth_trust_state(environment_id) VALUES($1) RETURNING revision")
        .bind(env).fetch_one(&admin).await?;
    let mut tx = f.pool.begin().await?;
    acct.lock_account_on(&mut tx).await?;
    let active = store::current(&mut tx, &site, Some(revision)).await?;
    for sql in [
        "SELECT id FROM aegaeon.environments WHERE id=$1 FOR UPDATE NOWAIT",
        "SELECT environment_id FROM aegaeon.environment_policies WHERE environment_id=$1 FOR UPDATE NOWAIT",
    ] {
        let err=sqlx::query(sql).bind(env).fetch_one(&admin).await.unwrap_err();
        assert_eq!(err.as_database_error().and_then(|e|e.code()).as_deref(),Some("55P03"));
    }
    // The split serving role cannot lock trust rows directly. Check
    // the additional row lock with a reader that also has UPDATE.
    let mut writer = admin.begin().await?;
    store::current(&mut writer, &site, Some(revision)).await?;
    let err = sqlx::query("SELECT environment_id FROM aegaeon.environment_local_auth_trust_state WHERE environment_id=$1 FOR UPDATE NOWAIT")
        .bind(env)
        .fetch_one(&admin)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55P03")
    );
    writer.rollback().await?;
    for key in [first, second] {
        assert_eq!(
            store::minimum(&mut tx, &site, &acct, None, &active).await,
            Err(FactorError::Invalid)
        );
        sqlx::query("INSERT INTO aegaeon.audit_events
            (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
             actor_type,actor_id,target_type,target_id,request_id,data)
            SELECT team_id,tenant_id,environment_id,'auth.local.webauthn.registered.v1',
            'authentication','success','info',to_timestamp($4::bigint),'end_user',$2,'end_user',$2,$3,
            jsonb_build_object('factor_id',$3::text,'discoverable_uv',true)
            FROM aegaeon.active_runtime_environments WHERE environment_id=$1")
            .bind(env).bind(user.to_string()).bind(key.to_string()).bind(site.now).execute(&mut *tx).await?;
    }
    store::minimum(&mut tx, &site, &acct, None, &active).await?;
    sqlx::query("UPDATE aegaeon.end_user_webauthn_credentials SET sign_count=$2 WHERE id=$1")
        .bind(first)
        .bind(i64::from(u32::MAX - 1))
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        store::minimum(&mut tx, &site, &acct, None, &active).await,
        Err(FactorError::Invalid)
    );
    tx.rollback().await?;
    let mut tx = f.pool.begin().await?;
    assert!(matches!(
        store::current(&mut tx, &site, Some(revision + 1)).await,
        Err(FactorError::Unavailable)
    ));
    tx.rollback().await?;
    admin.close().await;
    f.pool.close().await;
    Ok(())
}
