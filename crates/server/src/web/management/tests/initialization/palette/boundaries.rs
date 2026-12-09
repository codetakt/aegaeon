use super::*;

const ORIGIN: &str = "https://admin.aegaeon.test";

pub(super) async fn other_environment_preview(
    app: &axum::Router,
    team: Uuid,
    tenant: Uuid,
    cookie: &str,
    presentation: &Value,
) -> Result<HeaderValue, Box<dyn std::error::Error>> {
    let collection = format!("/api/v1/teams/{team}/tenants/{tenant}/environments");
    let (other, _) = send(
        app,
        request(
            &collection,
            json!({"name":"Other","slug":"other"}),
            cookie,
            ORIGIN,
            true,
        ),
        StatusCode::CREATED,
    )
    .await?;
    let id = other["id"].as_str().ok_or("other Environment id")?;
    let base = other["activeConfigurationVersionId"]
        .as_str()
        .ok_or("other active version")?;
    let versions = format!("/api/v1/teams/{team}/environments/{id}/configurationVersions");
    let (active, _) = send(
        app,
        read(&format!("{versions}/{base}"), cookie),
        StatusCode::OK,
    )
    .await?;
    let mut document = active["configurationDocument"].clone();
    document["presentation"] = presentation.clone();
    let draft = json!({"baseConfigurationVersionId":base,"configurationDocument":document,"previewPaletteWarnings":true});
    let (created, _) = send(
        app,
        request(&versions, draft, cookie, ORIGIN, true),
        StatusCode::CREATED,
    )
    .await?;
    let version = created["id"].as_str().ok_or("other draft id")?;
    let (preview, tag) = send(
        app,
        read(&format!("{versions}/{version}"), cookie),
        StatusCode::OK,
    )
    .await?;
    assert!(preview["paletteReview"]["diagnostics"]["pairs"].is_array());
    tag.ok_or_else(|| "other Environment preview ETag".into())
}

pub(super) async fn check_operator_credentials(
    app: &axum::Router,
    team: Uuid,
    cookie: &str,
    activate: &str,
    tag: &HeaderValue,
    approval: &Value,
) -> ManagementTestResult {
    let keys = format!("/api/v1/teams/{team}/apiKeys");
    let input = json!({"name":"palette reader","capabilities":["teamAdministration"]});
    let (created, _) = send(
        app,
        request(&keys, input, cookie, ORIGIN, true),
        StatusCode::CREATED,
    )
    .await?;
    let raw = created["apiKeyValue"].as_str().ok_or("team API key")?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {raw}"))?;
    auth.set_sensitive(true);
    let read_keys = Request::builder()
        .uri(&keys)
        .header(AUTHORIZATION, auth.clone())
        .body(Body::empty())?;
    send(app, read_keys, StatusCode::OK).await?;

    for (with_cookie, status) in [
        (false, StatusCode::FORBIDDEN),
        (true, StatusCode::BAD_REQUEST),
    ] {
        let mut req = request(activate, approval.clone(), cookie, ORIGIN, true);
        if !with_cookie {
            req.headers_mut().remove(axum::http::header::COOKIE);
            req.headers_mut().remove("x-csrf-token");
        }
        req.headers_mut().insert(AUTHORIZATION, auth.clone());
        req.headers_mut().insert(IF_MATCH, tag.clone());
        send(app, req, status).await?;
    }
    Ok(())
}
