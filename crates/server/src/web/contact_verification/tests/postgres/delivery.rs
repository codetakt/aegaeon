use super::*;
use crate::organizations::invitations::transport;
use serde_json::Value;
use std::sync::Mutex;

pub(super) async fn receive_proof(
    state: &AppState,
    ring: &PrivateKeyRing,
    operation: Uuid,
    received: &Mutex<Vec<Value>>,
) -> TestResult<Zeroizing<String>> {
    let domain_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.authorization_domains WHERE environment_id=$1",
    )
    .bind(state.environment_id)
    .fetch_one(&state.db_pool)
    .await?;
    assert_eq!(domain_count, 0);

    let wrong = transport::Credential::parse(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        [38; 32],
    ))
    .map_err(|()| "fixture credential")?;
    let credential = verification::test_credential()?;
    let trust = transport::trust::Trust::default();
    let tick = state
        .process_notification(Uuid::new_v4(), ring, &wrong, &trust)
        .await
        .map_err(|()| "ineligible worker cycle")?;
    assert!(!tick.claimed);
    assert!(received.lock().unwrap().is_empty());
    let before: (i16, i64, bool, bool) = sqlx::query_as("SELECT attempts,fence,lease_until IS NULL,encrypted_payload IS NOT NULL FROM aegaeon.notification_messages WHERE environment_id=$1 AND object_id=$2")
        .bind(state.environment_id).bind(operation).fetch_one(&state.db_pool).await?;
    assert_eq!(before, (0, 0, true, true));

    let tick = state
        .process_notification(Uuid::new_v4(), ring, &credential, &trust)
        .await
        .map_err(|()| "contact proof worker cycle")?;
    assert!(tick.claimed);
    assert_eq!(tick.outcome, Some("accepted"));
    let after: (i16, bool, String) = sqlx::query_as("SELECT attempts,encrypted_payload IS NULL,last_outcome FROM aegaeon.notification_messages WHERE environment_id=$1 AND object_id=$2")
        .bind(state.environment_id).bind(operation).fetch_one(&state.db_pool).await?;
    assert_eq!(after, (1, true, "accepted".into()));
    let messages = received.lock().unwrap();
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert_eq!(message["version"], 3);
    assert_eq!(message["template"], "contact_verification");
    assert_eq!(message["operationId"], operation.to_string());
    assert_eq!(message["environmentId"], state.environment_id.to_string());
    assert_eq!(message["address"], "Owner+Case@example.test");
    assert_eq!(message["fixtureMessageId"], message["messageId"]);
    assert_eq!(message["fixtureAuthorizationPresent"], true);
    Ok(Zeroizing::new(
        message["proof"]
            .as_str()
            .ok_or("missing verification code")?
            .to_owned(),
    ))
}

pub(super) async fn receive_notice(
    state: &AppState,
    ring: &PrivateKeyRing,
    received: &Mutex<Vec<Value>>,
) -> TestResult {
    let credential = verification::test_credential()?;
    let trust = transport::trust::Trust::default();
    let worker = Uuid::new_v4();
    let tick = state
        .process_notification(worker, ring, &credential, &trust)
        .await
        .map_err(|()| "contact notice worker cycle")?;
    assert_eq!(tick.outcome, Some("accepted"));
    let idle = state
        .process_notification(worker, ring, &credential, &trust)
        .await
        .map_err(|()| "idle contact worker cycle")?;
    assert!(!idle.claimed);
    let messages = received.lock().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1]["template"], "contact_changed");
    assert_eq!(messages[1]["address"], "Owner+Case@example.test");
    assert_eq!(
        messages[1]["environmentId"],
        state.environment_id.to_string()
    );
    assert!(messages[1].get("proof").is_none());
    Ok(())
}
