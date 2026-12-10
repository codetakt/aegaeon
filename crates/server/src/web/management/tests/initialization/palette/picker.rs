use super::*;

/// Schema of a pre-picker binary's `Theme` object (`deny_unknown_fields`).
/// Verifies rollback compatibility once an all-absent configuration version is active.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[allow(dead_code)]
struct PrePickerTheme {
    primary: String,
    primary_hover: String,
    on_primary: String,
    link: String,
    focus: String,
    page: String,
    surface: String,
    body_text: String,
    #[serde(default)]
    heading_text: Option<String>,
    border: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PrePickerColors {
    light: PrePickerTheme,
    dark: PrePickerTheme,
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_picker_options_lifecycle_and_pre_picker_rollback() -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = picker_scenario(&pool).await;
    finish(result, cleanup(control, pool, &name).await)
}

async fn picker_scenario(pool: &PgPool) -> ManagementTestResult {
    let init = initialize_management(pool, &input()).await?;
    let (app, cookie) = operator_app(pool, init.environment_id).await?;
    let versions = format!(
        "/api/v1/teams/{}/environments/{}/configurationVersions",
        init.team_id, init.environment_id
    );
    let post =
        |path: &str, value| request(path, value, &cookie, "https://admin.aegaeon.test", true);
    let base_doc: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(init.configuration_version_id)
    .fetch_one(pool)
    .await?;

    // 1. Blocking picker failure must be rejected with HTTP 400 BEFORE persisting a draft,
    // even when previewPaletteWarnings=true.
    let before_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM aegaeon.configuration_versions WHERE environment_id=$1",
    )
    .bind(init.environment_id)
    .fetch_one(pool)
    .await?;
    let mut blocking_colors = crate::web::presentation::fixture_palette();
    blocking_colors["light"]["primary"] = json!("#76B4C4"); // ordinary warning
    blocking_colors["light"]["pickerStyle"] = json!("outlined");
    blocking_colors["light"]["pickerBackground"] = json!("#102428");
    blocking_colors["light"]["pickerText"] = json!("#ffffff");
    let mut blocking_doc = base_doc.clone();
    blocking_doc["presentation"] = json!({"serviceName": "Picker Test", "colors": blocking_colors});
    let (blocking_err, _) = send(
        &app,
        post(
            &versions,
            json!({
                "baseConfigurationVersionId": init.configuration_version_id,
                "configurationDocument": blocking_doc,
                "previewPaletteWarnings": true
            }),
        ),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    assert_eq!(blocking_err["errorCode"], "invalid_request");
    assert_eq!(blocking_err["details"]["field"], "presentation.colors");
    let blocking_pairs = blocking_err["details"]["pairs"]
        .as_array()
        .ok_or("blocking pairs")?;
    assert_eq!(blocking_pairs.len(), 2);
    assert!(blocking_pairs
        .iter()
        .all(|p| p["acknowledgeable"] == false && p["state"] == "hover"));
    for preview in [
        "primaryActions",
        "pickerOptions",
        "secondaryActions",
        "signInFields",
        "decisionInformation",
        "errorNotice",
    ] {
        assert!(blocking_err["details"].get(preview).is_some(), "{preview}");
    }
    let after_blocking_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM aegaeon.configuration_versions WHERE environment_id=$1",
    )
    .bind(init.environment_id)
    .fetch_one(pool)
    .await?;
    assert_eq!(before_count, after_blocking_count);

    // 2. Opted-in outlined picker (light only) with ordinary primary warning stages, previews with v2,
    // requires exact If-Match, activates, and survives fresh reload.
    let mut outlined_colors = crate::web::presentation::fixture_palette();
    outlined_colors["light"]["primary"] = json!("#76B4C4");
    outlined_colors["light"]["pickerStyle"] = json!("outlined");
    let mut outlined_doc = base_doc.clone();
    outlined_doc["presentation"] = json!({"serviceName": "Picker Test", "colors": outlined_colors});
    let (outlined_draft, _) = send(
        &app,
        post(
            &versions,
            json!({
                "baseConfigurationVersionId": init.configuration_version_id,
                "configurationDocument": outlined_doc,
                "previewPaletteWarnings": true
            }),
        ),
        StatusCode::CREATED,
    )
    .await?;
    let outlined_id = outlined_draft["id"].as_str().ok_or("outlined id")?;
    let outlined_path = format!("{versions}/{outlined_id}");
    let (preview, tag) = send(&app, read(&outlined_path, &cookie), StatusCode::OK).await?;
    let tag = tag.ok_or("outlined preview ETag")?;
    assert_ne!(
        preview["paletteReview"]["fingerprint"],
        "3b5d011e1f3f21dcc11ebdf68a8c963da2058fe7cdc4099afb340d8bd84cc369"
    );
    assert!(
        preview["paletteReview"]["diagnostics"]["pickerOptions"]["light"]["normal"]
            .get("identifierForeground")
            .is_some()
    );
    assert!(
        preview["paletteReview"]["diagnostics"]["pickerOptions"]["dark"]["normal"]
            .get("identifierForeground")
            .is_none()
    );

    let mut stale = post(
        &format!("{outlined_path}/activate"),
        json!({"paletteAcknowledgmentReason": "Approve outlined picker with light primary"}),
    );
    stale
        .headers_mut()
        .insert(IF_MATCH, HeaderValue::from_static("\"stale\""));
    send(&app, stale, StatusCode::PRECONDITION_FAILED).await?;

    let mut activate_outlined = post(
        &format!("{outlined_path}/activate"),
        json!({"paletteAcknowledgmentReason": "Approve outlined picker with light primary"}),
    );
    activate_outlined.headers_mut().insert(IF_MATCH, tag);
    send(&app, activate_outlined, StatusCode::OK).await?;

    let runtime =
        crate::runtime_configuration::load_database_runtime_configuration(pool, &init.issuer_host)
            .await?;
    assert_eq!(
        runtime.active_configuration_version_id.to_string(),
        outlined_id
    );
    let (fresh_app, fresh_cookie) = operator_app(pool, init.environment_id).await?;
    let (reloaded_outlined, _) = send(
        &fresh_app,
        read(&outlined_path, &fresh_cookie),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        reloaded_outlined["paletteAcknowledgment"]["diagnostics"],
        preview["paletteReview"]["diagnostics"]
    );
    assert_eq!(
        reloaded_outlined["configurationDocument"]["presentation"]["colors"]["light"]
            ["pickerStyle"],
        "outlined"
    );

    // 3. Explicit "filled" without warnings activates directly and persists explicit "filled".
    let mut filled_colors = crate::web::presentation::fixture_palette();
    filled_colors["light"]["pickerStyle"] = json!("filled");
    filled_colors["light"]["pickerBackground"] = json!("#184E59");
    filled_colors["light"]["pickerText"] = json!("#FFFFFF");
    let mut filled_doc = base_doc.clone();
    filled_doc["presentation"] = json!({"serviceName": "Picker Filled", "colors": filled_colors});
    let (filled_draft, _) = send(
        &fresh_app,
        request(
            &versions,
            json!({
                "baseConfigurationVersionId": outlined_id,
                "configurationDocument": filled_doc
            }),
            &fresh_cookie,
            "https://admin.aegaeon.test",
            true,
        ),
        StatusCode::CREATED,
    )
    .await?;
    let filled_id = filled_draft["id"].as_str().ok_or("filled id")?;
    let filled_path = format!("{versions}/{filled_id}");
    send(
        &fresh_app,
        request(
            &format!("{filled_path}/activate"),
            json!({}),
            &fresh_cookie,
            "https://admin.aegaeon.test",
            true,
        ),
        StatusCode::OK,
    )
    .await?;
    let (reloaded_filled, _) = send(
        &fresh_app,
        read(&filled_path, &fresh_cookie),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        reloaded_filled["configurationDocument"]["presentation"]["colors"]["light"]["pickerStyle"],
        "filled"
    );
    assert_eq!(
        reloaded_filled["configurationDocument"]["presentation"]["colors"]["light"]
            ["pickerBackground"],
        "#184e59"
    );

    // 4. Rollback preparation: activate a version omitting all 5 picker members from both schemes.
    let mut rollback_doc = base_doc;
    rollback_doc["presentation"] = json!({
        "serviceName": "Rollback Ready",
        "colors": crate::web::presentation::fixture_palette()
    });
    let (rollback_draft, _) = send(
        &fresh_app,
        request(
            &versions,
            json!({
                "baseConfigurationVersionId": filled_id,
                "configurationDocument": rollback_doc
            }),
            &fresh_cookie,
            "https://admin.aegaeon.test",
            true,
        ),
        StatusCode::CREATED,
    )
    .await?;
    let rollback_id = rollback_draft["id"].as_str().ok_or("rollback id")?;
    send(
        &fresh_app,
        request(
            &format!("{versions}/{rollback_id}/activate"),
            json!({}),
            &fresh_cookie,
            "https://admin.aegaeon.test",
            true,
        ),
        StatusCode::OK,
    )
    .await?;

    // Summary listing works with historical opted-in rows present.
    let (summary_list, _) =
        send(&fresh_app, read(&versions, &fresh_cookie), StatusCode::OK).await?;
    let items = summary_list["configurationVersions"]
        .as_array()
        .ok_or("summary items")?;
    assert!(items.len() >= 4);

    // Active rollback version strictly parses under the pre-picker reader schema, while historical
    // opted-in rows are preserved untouched and rejected by a pre-picker reader.
    let active_stored: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(Uuid::parse_str(rollback_id)?)
    .fetch_one(pool)
    .await?;
    serde_json::from_value::<PrePickerColors>(active_stored["presentation"]["colors"].clone())?;

    let historical_stored: Value = sqlx::query_scalar(
        "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
    )
    .bind(Uuid::parse_str(outlined_id)?)
    .fetch_one(pool)
    .await?;
    assert!(
        serde_json::from_value::<PrePickerColors>(
            historical_stored["presentation"]["colors"].clone()
        )
        .is_err(),
        "pre-picker reader must fail canonicalization of opted-in historical version"
    );

    Ok(())
}
