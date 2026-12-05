use super::*;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_picker_shows_names_for_eligible_memberships() -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured_discovery(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(check_names(&f, &state))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn check_names(f: &Fixture, state: &AppState) -> TestResult {
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let sid = session(state, format!("organization-user-{}", f.users[1])).await?;
    let uri = selector_uri(state, &key)?;
    let silent = uri.replace("prompt=consent", "prompt=none");
    let second = uuid::Uuid::new_v4();
    roleless::add_membership(f, second, "second-org", json!(["reader"])).await?;
    let (status, unnamed) = page(state, &sid, &uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unnamed.matches("value=\"select:").count(), 2);
    scope_errors::authorize_error(state, &sid, &silent, "interaction_required").await?;
    set_name(f, second, "North & South").await?;
    let choice = [
        ("transaction", transaction(&unnamed)?),
        ("decision", "select:0"),
    ];
    let (status, first_named) = page(state, &sid, "/auth/consent", Some(&choice)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(first_named.contains("North &amp; South") && !first_named.contains("Allow access"));
    for (locale, id_label, fallback) in [
        ("en", "Organization ID", "Organization name unavailable"),
        ("ja", "組織 ID", "組織名が設定されていません"),
    ] {
        let (status, html) = page(state, &sid, &format!("{uri}&ui_locales={locale}"), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&format!(
            "<strong><bdi>{fallback}</bdi></strong><br>{id_label} <bdi>{IDENTIFIER}</bdi>"
        )));
        assert!(html.contains(&format!(
            "<strong><bdi>North &amp; South</bdi></strong><br>{id_label} <bdi>second-org</bdi>"
        )));
    }
    let (status, original) = page(state, &sid, &uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    set_name(f, second, "North").await?;
    let (status, renamed) = page(state, &sid, &uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(renamed.contains("<bdi>North</bdi>") && !renamed.contains("North &amp; South"));
    // A label edit requires a new choice before approval, with the same authority.
    let choice = [
        ("transaction", transaction(&original)?),
        ("decision", "select:0"),
    ];
    let (status, refreshed) = page(state, &sid, "/auth/consent", Some(&choice)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(refreshed.contains("<bdi>North</bdi>") && !refreshed.contains("Allow access"));
    let choice = [
        ("transaction", transaction(&refreshed)?),
        ("decision", "select:0"),
    ];
    let (status, approval) = page(state, &sid, "/auth/consent", Some(&choice)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(approval.contains("Allow access"));
    sqlx::query(
        "UPDATE aegaeon.organization_memberships SET state='removed',
                 revision=revision+1,grant_generation=grant_generation+1 WHERE environment_id=$1
                 AND domain_id=$2 AND organization_id=$3 AND end_user_id=$4",
    )
    .bind(state.environment_id)
    .bind(f.organization.scope.domain_id)
    .bind(second)
    .bind(f.users[1])
    .execute(&f.pool)
    .await?;
    let (status, current) = page(state, &sid, &uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        current.contains(IDENTIFIER)
            && !current.contains("second-org")
            && !current.contains("<bdi>North</bdi>")
    );
    // Removing one membership cannot make a new request select the other.
    scope_errors::authorize_error(state, "", &silent, "login_required").await?;
    scope_errors::authorize_error(state, &sid, &silent, "interaction_required").await?;
    assert_eq!(current.matches("value=\"select:").count(), 1);
    let choice = [
        ("transaction", transaction(&current)?),
        ("decision", "select:0"),
    ];
    let (status, approval) = page(state, &sid, "/auth/consent", Some(&choice)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(approval.contains("Allow access") && code(&approval, &state.issuer).is_err());
    set_name(f, f.organization.id, "Current members only").await?;
    let (_, signed_out) = page(state, "", &uri, None).await?;
    assert!(
        !signed_out.contains("Current members only") && !signed_out.contains("<bdi>North</bdi>")
    );
    Ok(())
}

async fn set_name(f: &Fixture, id: uuid::Uuid, name: &str) -> TestResult {
    sqlx::query(
        "UPDATE aegaeon.application_organizations SET display_name=$1,
                 display_revision=display_revision+1 WHERE environment_id=$2 AND id=$3",
    )
    .bind(name)
    .bind(f.organization.scope.environment_id)
    .bind(id)
    .execute(&f.pool)
    .await?;
    Ok(())
}
