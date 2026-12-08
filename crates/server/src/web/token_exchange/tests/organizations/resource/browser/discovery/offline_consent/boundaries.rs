//! Prompt handling, grant provenance and independent sender keys at the mounted endpoints.
use super::*;
use crate::offline_consent::Dependency;
use crate::remembered_consent::{remember, Decision};

pub(super) async fn silent_without_login(
    state: &AppState,
    key: &Ed25519KeyData,
    kind: GrantKind,
    scope: &str,
) -> TestResult {
    let req = push(state, key, kind, Some("none"), scope).await?;
    super::super::scope_errors::authorize_error(state, "", &req.uri, "login_required").await
}

pub(super) async fn decline_keeps_approval(
    state: &AppState,
    browser: &mut Browser,
    key: &Ed25519KeyData,
    kind: GrantKind,
    scope: &str,
) -> TestResult {
    let req = push(state, key, kind, Some("consent"), scope).await?;
    let form = browser.request(state, &req.uri, None).await?;
    let denied = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&form.body)?),
                ("decision", "deny"),
            ]),
        )
        .await?;
    let destination =
        crate::web::authorization_consent_tests::continuation_destination(&denied.body)?;
    let url = url::Url::parse(&destination)?;
    assert_eq!(url.origin().ascii_serialization(), "https://example.test");
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(
        pairs.get("error").map(|value| value.as_ref()),
        Some("access_denied")
    );
    assert!(!pairs.contains_key("code"));
    Ok(())
}

pub(super) async fn parent_key_isolation(
    state: &AppState,
    original: &Ed25519KeyData,
    other: &Ed25519KeyData,
    issued: &Value,
    kind: GrantKind,
) -> TestResult {
    let parent = issued["access_token"]
        .as_str()
        .ok_or("first access token")?;
    match kind {
        GrantKind::OidcOffline => {
            for method in [Method::GET, Method::POST] {
                assert!(userinfo(state, other, parent, method.clone())
                    .await?
                    .0
                    .is_client_error());
                assert_eq!(
                    userinfo(state, original, parent, method).await?.0,
                    StatusCode::OK
                );
            }
        }
        GrantKind::OrganizationOffline => {
            let audience = crate::resource_audience::organizations(&state.issuer);
            assert!(exchange(state, other, parent, &audience)
                .await?
                .0
                .is_client_error());
            let (status, issued) = exchange(state, original, parent, &audience).await?;
            assert_eq!(
                status,
                StatusCode::OK,
                "first family exchange {}",
                issued["error"]
            );
            let child = issued["access_token"].as_str().ok_or("first child")?;
            assert!(context(state, other, child).await?.is_client_error());
            assert_eq!(context(state, original, child).await?, StatusCode::OK);
        }
    }
    let root = issued["refresh_token"].as_str().ok_or("first family")?;
    assert_eq!(refresh(state, original, root).await?.0, StatusCode::OK);
    Ok(())
}

pub(super) async fn organization_still_requires_selection(
    state: &AppState,
    browser: &mut Browser,
    key: &Ed25519KeyData,
    scope: &str,
) -> TestResult {
    let details =
        json!([{"type": TYPE, "locations":[crate::resource_audience::organizations(&state.issuer)],
        "privileges":[PRIVILEGE],"selection":"interactive"}])
        .to_string();
    let silent = push_with_details(state, key, Some("none"), scope, Some(&details)).await?;
    let sid = browser
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("signed-in browser")?;
    super::super::scope_errors::authorize_error(state, sid, &silent.uri, "interaction_required")
        .await?;
    let req = push_with_details(state, key, None, scope, Some(&details)).await?;
    let picker = browser.request(state, &req.uri, None).await?;
    assert_eq!(picker.status, StatusCode::OK);
    assert!(picker.body.contains("value=\"select:0\""));
    assert!(
        !picker.body.contains("value=\"select:1\""),
        "single eligible organization"
    );
    let response = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&picker.body)?),
                ("decision", "select:0"),
            ]),
        )
        .await?;
    let code = issued_code(&response, &state.issuer)?;
    let (status, tokens) = redeem(state, key, &req, &code).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "resolved choice {}",
        tokens["error"]
    );
    assert!(tokens["refresh_token"].is_string());
    Ok(())
}

pub(super) async fn multiple_organizations(
    f: &Fixture,
    state: &AppState,
    browser: &mut Browser,
    key: &Ed25519KeyData,
    scope: &str,
) -> TestResult {
    let audience = crate::resource_audience::organizations(&state.issuer);
    let second = "second-organization";
    let mut tx = f.pool.begin().await?;
    let organization: uuid::Uuid = sqlx::query_scalar("INSERT INTO aegaeon.application_organizations
        (id,environment_id,domain_id,external_id,state) VALUES(gen_random_uuid(),$1,$2,$3,'active') RETURNING id")
        .bind(state.environment_id).bind(f.organization.scope.domain_id).bind(second)
        .fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO aegaeon.organization_memberships(environment_id,domain_id,organization_id,end_user_id,incarnation,state,roles)
                 VALUES($1,$2,$3,$4,gen_random_uuid(),'active',$5)")
        .bind(state.environment_id).bind(f.organization.scope.domain_id).bind(organization)
        .bind(f.users[1]).bind(json!(["reader"])).execute(&mut *tx).await?;
    tx.commit().await?;

    let selection = json!([{"type": TYPE, "locations":[audience],
        "privileges":[PRIVILEGE],"selection":"interactive"}])
    .to_string();
    let req = push_with_details(state, key, None, scope, Some(&selection)).await?;
    let picker = browser.request(state, &req.uri, None).await?;
    assert_eq!(picker.status, StatusCode::OK);
    assert!(
        picker.body.contains("value=\"select:0\"") && picker.body.contains("value=\"select:1\"")
    );
    let multiple = json!([{"type":GRANT_TYPE, "locations":[audience], "organizations":[
        {"identifier":IDENTIFIER,"privileges":[PRIVILEGE]},
        {"identifier":second,"privileges":[PRIVILEGE]}
    ]}])
    .to_string();
    let req = push_with_details(state, key, None, scope, Some(&multiple)).await?;
    let sid = browser
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("browser session")?;
    super::super::scope_errors::authorize_error(
        state,
        sid,
        &req.uri,
        "invalid_authorization_details",
    )
    .await?;
    let req = push_with_details(state, key, Some("consent"), scope, Some(&multiple)).await?;
    let form = browser.request(state, &req.uri, None).await?;
    assert_eq!(form.status, StatusCode::OK);
    assert!(form.body.contains("action=\"/auth/consent\""));
    assert!(!form.body.contains("name=\"remember\""));
    Ok(())
}

pub(super) async fn userinfo_when_approval_store_is_unavailable(
    state: &AppState,
    key: &Ed25519KeyData,
    access: &str,
    approval: uuid::Uuid,
) -> TestResult {
    let mut writer = state.db_pool.begin().await?;
    sqlx::query("SELECT id FROM aegaeon.remembered_consents WHERE id=$1 FOR UPDATE")
        .bind(approval)
        .fetch_one(&mut *writer)
        .await?;
    for method in [Method::GET, Method::POST] {
        let (status, reply) = userinfo(state, key, access, method).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(reply.get("sub").is_none());
    }
    writer.rollback().await?;
    assert_eq!(
        userinfo(state, key, access, Method::GET).await?.0,
        StatusCode::OK
    );
    Ok(())
}

pub(super) async fn capacity_and_policy_withdrawal(
    state: &AppState,
    browser: &mut Browser,
    key: &Ed25519KeyData,
    kind: GrantKind,
    scope: &str,
    dependency: &Dependency,
    once: &str,
) -> TestResult {
    let mut existing = dependency.authority.clone();
    let mut tx = state.db_pool.begin().await?;
    for n in 0..64 {
        existing.token_resource = format!("https://resource.example/{n}");
        assert!(matches!(
            remember(&mut tx, &existing, &dependency.ceiling, 1800).await?,
            Decision::Remembered(_)
        ));
    }
    tx.commit().await?;
    let req = push(state, key, kind, Some("consent"), scope).await?;
    let form = browser.request(state, &req.uri, None).await?;
    let full = browser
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
    assert_eq!(full.status, StatusCode::OK);
    assert!(full.body.contains("上限"), "capacity must be disclosed");
    assert!(
        !full.body.contains("name=\"remember\"") && !full.body.contains("aegaeon-continuation")
    );
    let response = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&full.body)?),
                ("decision", "approve"),
            ]),
        )
        .await?;
    let code = issued_code(&response, &state.issuer)?;
    let pending = push(state, key, kind, Some("consent"), scope).await?;
    let pending = browser.request(state, &pending.uri, None).await?;

    let b = &dependency.binding;
    let mut tx = state.db_pool.begin().await?;
    assert!(policy::withdraw(
        &mut tx,
        state.environment_id,
        b.registration.registration_id,
        b.policy_id,
        b.policy_revision
    )
    .await?
    .is_some());
    tx.commit().await?;
    assert!(refresh(state, key, once).await?.0.is_client_error());
    assert!(redeem(state, key, &req, &code).await?.0.is_client_error());
    let result = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&pending.body)?),
                ("decision", "approve"),
            ]),
        )
        .await?;
    let destination = match result.status {
        StatusCode::FOUND => result.location.ok_or("missing denial redirect")?,
        StatusCode::OK => {
            crate::web::authorization_consent_tests::continuation_destination(&result.body)?
        }
        other => return Err(format!("pending authorization withdrawal returned {other}").into()),
    };
    let redirected = url::Url::parse(&destination)?;
    assert_eq!(
        redirected.origin().ascii_serialization(),
        "https://example.test"
    );
    let params: std::collections::HashMap<_, _> = redirected.query_pairs().collect();
    assert_eq!(
        params.get("error").map(|v| v.as_ref()),
        Some("access_denied")
    );
    assert!(!params.contains_key("code"));

    let req = push(state, key, kind, Some("consent"), scope).await?;
    let form = browser.request(state, &req.uri, None).await?;
    assert!(!form.body.contains("name=\"remember\""));
    let allowed = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&form.body)?),
                ("decision", "approve"),
            ]),
        )
        .await?;
    let (status, independent) =
        redeem(state, key, &req, &issued_code(&allowed, &state.issuer)?).await?;
    assert_eq!(status, StatusCode::OK);
    let access = independent["access_token"]
        .as_str()
        .ok_or("ordinary access")?;
    assert!(state
        .tokens
        .store
        .try_get_bearer_meta(access)?
        .ok_or("ordinary access metadata")?
        .offline_dependency
        .is_none());
    let root = independent["refresh_token"]
        .as_str()
        .ok_or("ordinary refresh")?;
    assert_eq!(refresh(state, key, root).await?.0, StatusCode::OK);
    Ok(())
}
