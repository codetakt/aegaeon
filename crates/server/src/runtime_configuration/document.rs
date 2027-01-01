mod parser;
mod schema;
mod state;
mod validation;

#[cfg(test)]
mod tests;

pub(crate) use parser::parse_reviewed_configuration_document;
pub use parser::parse_runtime_configuration_document;
pub(crate) use validation::validate_end_user_rp_host_and_origin;
/// Bind contact verification and recovery policies to the database Environment.
/// Each optional section is also validated by the typed document parser.
pub(crate) fn validate_identity_policy_owners(
    raw: &serde_json::Value,
    environment: uuid::Uuid,
) -> Result<(), &'static str> {
    for (path, message) in [
        (
            "/contactVerification/environmentId",
            "configurationDocument.contactVerification.environmentId must match the Environment",
        ),
        (
            "/passwordRecovery/environmentId",
            "configurationDocument.passwordRecovery.environmentId must match the Environment",
        ),
    ] {
        if let Some(owner) = raw.pointer(path) {
            let id = owner
                .as_str()
                .and_then(|value| uuid::Uuid::parse_str(value).ok());
            if id != Some(environment) {
                return Err(message);
            }
        }
    }
    Ok(())
}

pub(crate) use schema::{
    parse_configuration_document_v1, parse_federation_document_value,
    serialize_canonical_configuration_document_v1, ConfigurationDocumentV1, PresentationDocument,
};
pub use state::{RuntimeConfigurationState, RuntimeKeyStoreConfiguration};
