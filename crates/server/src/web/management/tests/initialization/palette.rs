use super::*;
use axum::http::{
    header::{AUTHORIZATION, ETAG, IF_MATCH},
    HeaderValue,
};
use serde_json::{json, Value};
mod boundaries;
mod picker;
mod readers;
mod revocation;

pub(super) async fn send(
    app: &axum::Router,
    req: Request<Body>,
    expected: StatusCode,
) -> Result<(Value, Option<HeaderValue>), Box<dyn std::error::Error>> {
    let response =
        crate::web::test_support::with_oidc_fixture_key(app.clone().oneshot(req)).await??;
    let status = response.status();
    let tag = response.headers().get(ETAG).cloned();
    let content = body::to_bytes(response.into_body(), 1024 * 1024).await?;
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&content));
    Ok((serde_json::from_slice(&content)?, tag))
}

fn read(path: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_palette_acknowledgment_requires_exact_preview_and_survives_reload(
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = scenario(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

pub(super) async fn operator_app(
    pool: &PgPool,
    environment: Uuid,
) -> Result<(axum::Router, String), Box<dyn std::error::Error>> {
    login_with_management_state(pool, operator_management(pool, environment).await?).await
}

pub(super) async fn operator_management(
    pool: &PgPool,
    environment: Uuid,
) -> Result<crate::web::management::ManagementState, Box<dyn std::error::Error>> {
    let mut management = test_management_state();
    management.cfg = std::sync::Arc::new(
        crate::web::management::ManagementConfig::try_from_env_with_database(pool).await?,
    );
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(environment);
    management.sessions = std::sync::Arc::new(
        crate::web::management::state::ManagementSessionStore::from_postgres(
            &management.cfg,
            pool.clone(),
            &namespace,
        )?,
    );
    Ok(management)
}

async fn scenario(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let (app, cookie) = operator_app(pool, init.environment_id).await?;
    let versions = format!(
        "/api/v1/teams/{}/environments/{}/configurationVersions",
        init.team_id, init.environment_id
    );
    let post =
        |path: &str, value| request(path, value, &cookie, "https://admin.aegaeon.test", true);
    let mut document: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(init.configuration_version_id)
    .fetch_one(pool)
    .await?;
    let mut colors = crate::web::presentation::fixture_palette();
    document["policy"]["oidcEnabled"] = json!(true);
    document["scopeAllowlist"] = json!(["openid", "offline_access"]);
    crate::web::test_support::seed_oidc_configuration(
        pool,
        &crate::web::test_support::TestEnvironment {
            team_id: init.team_id,
            tenant_id: init.tenant_id,
            environment_id: init.environment_id,
            issuer_host: init.issuer_host.clone(),
            issuer_url: format!("https://{}", init.issuer_host),
        },
        serde_json::from_value(document["policy"].clone())?,
        "palette-test",
    )
    .await?;
    colors["light"]["primary"] = json!("#5CA6B6");
    document["presentation"] = json!({"serviceName":"Example", "colors":colors});
    let mut draft = json!({"baseConfigurationVersionId":init.configuration_version_id, "configurationDocument":document});
    send(
        &app,
        post(&versions, draft.clone()),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    draft["previewPaletteWarnings"] = json!(true);
    let (first, _) = send(&app, post(&versions, draft.clone()), StatusCode::CREATED).await?;
    let (second, _) = send(&app, post(&versions, draft.clone()), StatusCode::CREATED).await?;
    let foreign_tag = boundaries::other_environment_preview(
        &app,
        init.team_id,
        init.tenant_id,
        &cookie,
        &draft["configurationDocument"]["presentation"],
    )
    .await?;
    let path = format!("{versions}/{}", first["id"].as_str().ok_or("draft id")?);
    let second_path = format!(
        "{versions}/{}",
        second["id"].as_str().ok_or("second draft id")?
    );
    let (preview, tag) = send(&app, read(&path, &cookie), StatusCode::OK).await?;
    let tag = tag.ok_or("missing preview ETag")?;
    let (_, other) = send(&app, read(&second_path, &cookie), StatusCode::OK).await?;
    let other = other.ok_or("missing second ETag")?;
    assert_ne!(tag, other);
    assert!(preview["paletteAcknowledgment"].is_null());
    let pair = preview["paletteReview"]["diagnostics"]["pairs"]
        .as_array()
        .ok_or("pairs")?
        .iter()
        .find(|p| p["foreground"] == "onPrimary" && p["background"] == "primary")
        .ok_or("button pair")?;
    assert!((2.5..4.5).contains(&pair["measuredRatio"].as_f64().ok_or("ratio")?));
    let activate = format!("{path}/activate");
    let reason = "Retain the reviewed primary button color";
    let approval = json!({"paletteAcknowledgmentReason":reason});
    send(&app, post(&activate, json!({})), StatusCode::BAD_REQUEST).await?;
    send(
        &app,
        post(&activate, approval.clone()),
        StatusCode::PRECONDITION_REQUIRED,
    )
    .await?;
    for stale in [
        other,
        foreign_tag,
        HeaderValue::from_static("*"),
        HeaderValue::from_static("W/\"preview\""),
    ] {
        let mut req = post(&activate, approval.clone());
        req.headers_mut().insert(IF_MATCH, stale);
        send(&app, req, StatusCode::PRECONDITION_FAILED).await?;
    }
    let mut missing_reason = post(&activate, json!({"paletteAcknowledgmentReason":" "}));
    missing_reason.headers_mut().insert(IF_MATCH, tag.clone());
    send(&app, missing_reason, StatusCode::BAD_REQUEST).await?;
    boundaries::check_operator_credentials(&app, init.team_id, &cookie, &activate, &tag, &approval)
        .await?;
    let (unchanged, before_tag) = send(&app, read(&path, &cookie), StatusCode::OK).await?;
    assert_eq!(unchanged, preview);
    assert_eq!(before_tag.as_ref(), Some(&tag));
    let mut req = post(&activate, approval);
    req.headers_mut().insert(IF_MATCH, tag);
    send(&app, req, StatusCode::OK).await?;
    let runtime =
        crate::runtime_configuration::load_database_runtime_configuration(pool, &init.issuer_host)
            .await?;
    assert_eq!(
        runtime.active_configuration_version_id.to_string(),
        first["id"]
    );
    assert_eq!(runtime.state.presentation.service_name(), Some("Example"));
    let (fresh_app, fresh_cookie) = operator_app(pool, init.environment_id).await?;
    let (active, _) = send(&fresh_app, read(&path, &fresh_cookie), StatusCode::OK).await?;
    let accepted = &active["paletteAcknowledgment"];
    assert_eq!(
        accepted["diagnostics"],
        preview["paletteReview"]["diagnostics"]
    );
    assert_eq!(
        accepted["fingerprint"],
        preview["paletteReview"]["fingerprint"]
    );
    assert_eq!(accepted["reason"], reason);
    assert_eq!(accepted["actorId"], init.administrator_id.to_string());
    assert_eq!(accepted["environmentId"], init.environment_id.to_string());
    assert_eq!(accepted["configurationVersionId"], first["id"]);
    assert!(accepted["acceptedAt"].is_string());
    readers::check(
        &fresh_app,
        &fresh_cookie,
        pool,
        init.team_id,
        init.environment_id,
        first["id"].as_str().ok_or("active id")?,
        &init.issuer_host,
    )
    .await?;
    Ok(())
}
