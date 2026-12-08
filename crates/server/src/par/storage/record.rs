use super::ParStorageError;
use crate::par::{ParRequest, StoredParRequest};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct StoredParRequestRecord {
    #[serde(deserialize_with = "read_version")]
    version: u8,
    request: ParRequest,
    expires_at_epoch_secs: u64,
    client_id: String,
}

fn read_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    let version = u8::deserialize(d)?;
    match version {
        3 | 4 => Ok(version),
        _ => Err(serde::de::Error::custom(
            "obsolete pushed authorization format",
        )),
    }
}

impl TryFrom<StoredParRequest> for StoredParRequestRecord {
    type Error = ParStorageError;

    fn try_from(mut stored: StoredParRequest) -> Result<Self, Self::Error> {
        stored.request.client_secret = None;
        Ok(Self {
            version: if stored.request.offline_consent.is_some() {
                4
            } else {
                3
            },
            request: stored.request,
            expires_at_epoch_secs: system_time_to_epoch_secs(stored.expires_at)?,
            client_id: stored.client_id,
        })
    }
}

impl TryFrom<StoredParRequestRecord> for StoredParRequest {
    type Error = ParStorageError;

    fn try_from(record: StoredParRequestRecord) -> Result<Self, Self::Error> {
        if (record.version == 4) != record.request.offline_consent.is_some() {
            return Err(ParStorageError::Serialize(
                "inconsistent offline permission binding".into(),
            ));
        }
        Ok(Self {
            request: record.request,
            expires_at: epoch_secs_to_system_time(record.expires_at_epoch_secs)?,
            client_id: record.client_id,
            authorize_continuation: None,
        })
    }
}

fn system_time_to_epoch_secs(time: SystemTime) -> Result<u64, ParStorageError> {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| ParStorageError::ExpiryOutOfRange)
}

fn epoch_secs_to_system_time(seconds: u64) -> Result<SystemTime, ParStorageError> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or(ParStorageError::ExpiryOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stored_request() -> StoredParRequest {
        StoredParRequest {
            request: ParRequest {
                offline_consent: None,
                authenticated_dpop_jkt: None,
                dpop_jkt: None,
                client_id: "client".to_string(),
                redirect_uri: "https://client.example/cb".to_string(),
                response_type: "code".to_string(),
                response_mode: None,
                iss: None,
                resource: None,
                state: Some("state".to_string()),
                code_challenge: Some("challenge".to_string()),
                code_challenge_method: Some("S256".to_string()),
                scope: None,
                prompt: None,
                ui_locales: None,
                nonce: None,
                acr_values: None,
                max_age: None,
                authorization_details: None,
                client_secret: None,
                client_authenticated: true,
                request_object: None,
                request_object_claims: None,
            },
            expires_at: SystemTime::now() + Duration::from_secs(60),
            client_id: "client".to_string(),
            authorize_continuation: Some("local".to_string()),
        }
    }

    #[test]
    fn legacy_offline_request_has_no_operator_policy_binding(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut stored = sample_stored_request();
        stored.request.client_authenticated = true;
        stored.request.scope = Some("openid offline_access".to_owned());
        let mut wire = serde_json::to_value(StoredParRequestRecord::try_from(stored)?)?;
        assert_eq!(wire["version"], 3);
        assert!(wire["request"].get("offline_consent").is_none());
        let legacy: StoredParRequestRecord = serde_json::from_value(wire.clone())?;
        assert!(StoredParRequest::try_from(legacy)?
            .request
            .offline_consent
            .is_none());

        wire["version"] = 4.into();
        let incomplete: StoredParRequestRecord = serde_json::from_value(wire)?;
        assert!(StoredParRequest::try_from(incomplete).is_err());
        Ok(())
    }

    #[test]
    fn stored_record_roundtrip_drops_process_local_reservation() -> Result<(), String> {
        let record = StoredParRequestRecord::try_from(sample_stored_request()).map_err(|err| {
            format!("sample stored request should encode as a storage record: {err}")
        })?;
        let decoded = StoredParRequest::try_from(record)
            .map_err(|err| format!("storage record should decode: {err}"))?;

        assert_eq!(decoded.client_id, "client");
        assert!(decoded.authorize_continuation.is_none());
        Ok(())
    }

    #[test]
    fn stored_record_never_retains_current_or_legacy_secrets(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut stored = sample_stored_request();
        stored.request.client_secret = Some("secret-sentinel".into());
        assert!(!format!("{stored:?}").contains("secret-sentinel"));
        let record = StoredParRequestRecord::try_from(stored)?;
        assert!(record.request.client_secret.is_none());
        let mut value = serde_json::to_value(record)?;
        assert!(value["request"].get("client_secret").is_none());
        value["request"]["client_secret"] = serde_json::json!("legacy-secret-sentinel");
        let decoded: StoredParRequestRecord = serde_json::from_value(value)?;
        assert!(decoded.request.client_secret.is_none());
        let restored = StoredParRequest::try_from(decoded)?;
        assert!(restored.request.client_authenticated);
        assert_eq!(restored.request.state.as_deref(), Some("state"));
        let rewritten = serde_json::to_string(&StoredParRequestRecord::try_from(restored)?)?;
        assert!(!rewritten.contains("secret"));
        Ok(())
    }

    #[test]
    fn stored_record_preserves_prompt_and_accepts_legacy_absence(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let record = StoredParRequestRecord::try_from(sample_stored_request())?;
        let mut value = serde_json::to_value(record)?;
        value["request"]
            .as_object_mut()
            .ok_or("request missing")?
            .remove("prompt");
        let legacy: StoredParRequestRecord = serde_json::from_value(value.clone())?;
        assert!(serde_json::to_value(legacy)?["request"]
            .get("prompt")
            .is_none());
        for prompt in ["consent", "login consent", "none", ""] {
            value["request"]["prompt"] = serde_json::json!(prompt);
            let decoded: StoredParRequestRecord = serde_json::from_value(value.clone())?;
            let stored = StoredParRequest::try_from(decoded)?;
            let encoded = serde_json::to_value(StoredParRequestRecord::try_from(stored)?)?;
            assert_eq!(encoded["request"]["prompt"], prompt);
        }
        value["request"]["prompt"] = serde_json::json!(["consent"]);
        assert!(serde_json::from_value::<StoredParRequestRecord>(value).is_err());
        Ok(())
    }
    #[test]
    fn stored_record_response_mode_roundtrip_excludes_credentials(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for mode in [None, Some("query"), Some("form_post")] {
            let mut stored = sample_stored_request();
            stored.request.response_mode = mode.map(str::to_owned);
            stored.request.client_secret = Some("mode-secret-sentinel".into());
            let encoded = serde_json::to_string(&StoredParRequestRecord::try_from(stored)?)?;
            assert!(!encoded.contains("secret"));
            let restored = StoredParRequest::try_from(serde_json::from_str::<
                StoredParRequestRecord,
            >(&encoded)?)?;
            assert_eq!(restored.request.response_mode.as_deref(), mode);
            assert!(restored.request.client_secret.is_none());
        }
        Ok(())
    }
}
