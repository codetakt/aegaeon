//! Delivery route selected and approved with the Environment configuration.
use super::{operators::mutations::delivery::Channel, AuthorityError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Route {
    pub(crate) environment_id: Uuid,
    pub(crate) channel: Channel,
}

impl Route {
    pub(crate) fn channel_for(
        self,
        environment: Uuid,
        deployment: Uuid,
    ) -> Result<Channel, AuthorityError> {
        self.validate()?;
        if self.environment_id != environment
            || self
                .channel
                .encryption
                .as_ref()
                .is_none_or(|key| key.deployment_id != deployment)
        {
            return Err(AuthorityError::Forbidden);
        }
        Ok(self.channel)
    }

    pub(crate) fn validate(&self) -> Result<(), AuthorityError> {
        self.channel.validate_environment(self.environment_id)
    }
}

#[cfg(test)]
pub(crate) fn test_route(environment: Uuid) -> Result<serde_json::Value, base64::DecodeError> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    let pem = include_str!("../../tests/fixtures/rsa2048-public.pem");
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let public = STANDARD.decode(encoded)?;
    let pin = URL_SAFE_NO_PAD.encode(aegaeon_crypto::hash::sha256_digest(&public));
    Ok(serde_json::json!({
        "environmentId": environment,
        "channel": {
            "endpoint":"https://adapter.example/envelopes",
            "credentialSha256":"ab".repeat(32),
            "encryption":{
                "version":"identity_1", "deploymentId":uuid::Uuid::new_v4(),
                "publicSpki":URL_SAFE_NO_PAD.encode(&public), "spkiSha256":pin,
                "notBefore":10, "sealUntil":20, "openUntil":30
            }
        }
    }))
}
