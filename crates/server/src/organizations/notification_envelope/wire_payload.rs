use super::{MessageContext, Scope};
use serde::{Deserialize, Deserializer};
use uuid::Uuid;

// Only read the routing fields. The worker can compare them without copying
// recipient addresses, proofs or other purpose-specific data out of the body.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePayload<'a> {
    version: u8,
    template_version: u32,
    #[serde(borrow)]
    template: std::borrow::Cow<'a, str>,
    scope: WireScope,
    message_id: Uuid,
    environment_id: Uuid,
    #[serde(default, deserialize_with = "present_domain")]
    domain_id: Option<Uuid>,
    expires_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireScope {
    Environment,
    Organization,
}

// Environment messages omit domainId entirely. Its presence requires a UUID.
fn present_domain<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Uuid>, D::Error> {
    Uuid::deserialize(deserializer).map(Some)
}

pub(super) fn matches(context: &MessageContext, plaintext: &[u8]) -> bool {
    let Ok(body) = serde_json::from_slice::<WirePayload<'_>>(plaintext) else {
        return false;
    };
    let scope_matches = match (&context.scope, body.scope) {
        (Scope::Environment { environment_id }, WireScope::Environment) => {
            body.environment_id == *environment_id && body.domain_id.is_none()
        }
        (
            Scope::Organization {
                environment_id,
                domain_id,
                ..
            },
            WireScope::Organization,
        ) => body.environment_id == *environment_id && body.domain_id == Some(*domain_id),
        _ => false,
    };
    scope_matches
        && body.version == 4
        && body.template_version == context.template_version
        && body.template == context.template
        && body.message_id == context.message_id
        && body.expires_at == context.expires_at
}
