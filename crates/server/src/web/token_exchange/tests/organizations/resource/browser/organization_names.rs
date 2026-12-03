use super::*;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_consent_identifies_the_authorized_organization_in_both_languages(
) -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(check_consent(&f, &state))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn check_consent(f: &Fixture, state: &AppState) -> TestResult {
    let sid = session(state, format!("organization-user-{}", f.users[1])).await?;
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let uri = authorize_selection(
        state,
        &key,
        json!({"identifier":IDENTIFIER,"privileges":[PRIVILEGE]}),
    )?;
    for (locale, id_label, unavailable) in [
        ("en", "Organization ID", "Organization name unavailable"),
        ("ja", "組織 ID", "組織名が設定されていません"),
    ] {
        for (name, expected) in [
            (None, unavailable),
            (Some("North & South"), "North &amp; South"),
        ] {
            set_name(f, name).await?;
            let (status, html) = page_in_language(state, &sid, &uri, None, Some(locale)).await?;
            assert_eq!(status, StatusCode::OK);
            let (disclosures, _) = html
                .split_once("<form method=\"post\" action=\"/auth/consent\">")
                .ok_or("missing decision form")?;
            assert!(disclosures.contains(&format!(
                "<strong><bdi>{expected}</bdi></strong><br>{id_label} <bdi>{IDENTIFIER}</bdi>"
            )));
            let token = transaction(&html)?;
            let before = stored(f, token).await?;
            assert_eq!(before.3["version"], 2);
            assert!(!before.3.to_string().contains("North & South"));
            let fields = [("transaction", token), ("decision", "approve")];
            set_name(f, Some("Renamed")).await?;
            let (status, current) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
            assert_eq!(status, StatusCode::OK);
            assert!(code(&current, &state.issuer).is_err());
            assert!(current.contains(&format!("<html lang=\"{locale}\">")));
            assert!(current.contains("<strong><bdi>Renamed</bdi></strong>"));
            assert!(!current.contains("North &amp; South"));
            let next = transaction(&current)?;
            assert_ne!(next, token);
            let after = stored(f, next).await?;
            assert_eq!((before.0, before.1, before.2), (after.0, after.1, after.2));
            assert_eq!(after.3["organization"], before.3["organization"]);
            assert!(!after.3.to_string().contains("Renamed"));
            assert_eq!(
                page(state, &sid, "/auth/consent", Some(&fields)).await?.0,
                StatusCode::BAD_REQUEST
            );
            let fields = [("transaction", next), ("decision", "approve")];
            let (status, approved) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
            assert_eq!(status, StatusCode::OK);
            code(&approved, &state.issuer)?;
        }
    }
    let (_, html) = page(state, &sid, &uri, None).await?;
    let old = transaction(&html)?;
    let row = stored(f, old).await?;
    // The preceding release stored the approval before organization names were displayed.
    sqlx::query(
        "UPDATE aegaeon.authorization_consents
         SET request_snapshot=jsonb_set(request_snapshot - 'name_digest','{version}','1'::jsonb)
         WHERE id=$1 AND environment_id=$2",
    )
    .bind(row.0)
    .bind(f.organization.scope.environment_id)
    .execute(&f.pool)
    .await?;
    let fields = [("transaction", old), ("decision", "approve")];
    let (status, refreshed) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(refreshed.contains("<strong><bdi>Renamed</bdi></strong>"));
    assert!(code(&refreshed, &state.issuer).is_err());
    let new = transaction(&refreshed)?;
    let updated = stored(f, new).await?;
    assert_eq!((row.0, row.1, row.2), (updated.0, updated.1, updated.2));
    assert_eq!(updated.3["version"], 2);
    let fields = [("transaction", new), ("decision", "deny")];
    let (_, denied) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
    assert!(denied.contains("error=access_denied"));
    Ok(())
}

async fn stored(f: &Fixture, token: &str) -> TestResult<(uuid::Uuid, String, String, Value)> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    Ok(sqlx::query_as(
        "SELECT id,created_at::text,expires_at::text,request_snapshot
         FROM aegaeon.authorization_consents WHERE environment_id=$1 AND token_sha256=$2 AND decision IS NULL",
    ).bind(f.organization.scope.environment_id)
    .bind(URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(token.as_bytes())))
    .fetch_one(&f.pool).await?)
}

async fn set_name(f: &Fixture, name: Option<&str>) -> TestResult {
    let result = sqlx::query(
        "UPDATE aegaeon.application_organizations SET display_name=$1,display_revision=display_revision+1
         WHERE environment_id=$2 AND domain_id=$3 AND id=$4",
    )
    .bind(name)
    .bind(f.organization.scope.environment_id)
    .bind(f.organization.scope.domain_id)
    .bind(f.organization.id)
    .execute(&f.pool).await?;
    assert_eq!(result.rows_affected(), 1);
    Ok(())
}
