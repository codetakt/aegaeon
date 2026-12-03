use super::*;
use crate::organizations::environment_delivery::test_route;
use crate::runtime_configuration::load_database_runtime_configuration;
use serde_json::{json, Value};

#[tokio::test]
#[ignore = "requires PostgreSQL with CREATEDB; uses an isolated disposable database"]
async fn pg_configuration_activates_delivery_for_its_own_domainless_environment(
) -> ManagementTestResult {
    let (control, management, name) = database_with_management().await?;
    let result: ManagementTestResult = async {
        let initial = initialize_management(&management, &input()).await?;
        let runtime = crate::web::test_support::test_runtime_pool(&management).await?;
        let (app, session) = authenticated_app(&management).await?;
        let root = format!(
            "/api/v1/teams/{}/environments/{}/configurationVersions",
            initial.team_id, initial.environment_id,
        );
        let domains: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegaeon.authorization_domains WHERE environment_id=$1",
        )
        .bind(initial.environment_id)
        .fetch_one(&runtime)
        .await?;
        assert_eq!(domains, 0);
        let mut document: Value = sqlx::query_scalar(
            "SELECT configuration_document FROM aegaeon.configuration_versions WHERE id=$1",
        )
        .bind(initial.configuration_version_id)
        .fetch_one(&management)
        .await?;
        let post = |uri: &str, payload: Value| {
            app.clone().oneshot(request(
                uri,
                payload,
                &session,
                "https://admin.aegaeon.test",
                true,
            ))
        };
        for owner in [Uuid::new_v4(), initial.environment_id] {
            document["environmentNotificationDelivery"] = test_route(owner)?;
            let response = post(
                &root,
                json!({
                    "baseConfigurationVersionId":initial.configuration_version_id,
                    "configurationDocument":document,
                }),
            )
            .await?;
            let status = response.status();
            let value: Value =
                serde_json::from_slice(&body::to_bytes(response.into_body(), 65536).await?)?;
            let before =
                load_database_runtime_configuration(&runtime, &initial.issuer_host).await?;
            assert_eq!(
                before.active_configuration_version_id,
                initial.configuration_version_id
            );
            assert!(before.state.environment_notification_delivery.is_none());
            if owner != initial.environment_id {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
                continue;
            }
            assert_eq!(status, StatusCode::CREATED, "{value}");
            let draft = value["id"]
                .as_str()
                .ok_or("missing configuration version id")?;
            let activated = post(&format!("{root}/{draft}/activate"), json!({})).await?;
            assert_eq!(activated.status(), StatusCode::OK);
            let selected =
                load_database_runtime_configuration(&runtime, &initial.issuer_host).await?;
            assert_eq!(
                selected.active_configuration_version_id,
                Uuid::parse_str(draft)?
            );
            let route = selected
                .state
                .environment_notification_delivery
                .ok_or("missing selected route")?;
            assert_eq!(
                serde_json::to_value(route)?,
                document["environmentNotificationDelivery"]
            );
        }
        Ok(())
    }
    .await;
    finish(result, cleanup(control, management, &name).await)
}
