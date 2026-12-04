use serde_json::Value;

use crate::management::types::PolicyDocument;

#[derive(Clone, Debug)]
pub struct RuntimeConfigurationState {
    pub policy: PolicyDocument,
    pub scope_allowlist: Vec<String>,
    pub key_store: RuntimeKeyStoreConfiguration,
    pub(crate) presentation: crate::web::PresentationSettings,
    pub(crate) environment_notification_delivery:
        Option<crate::organizations::environment_delivery::Route>,
}

#[derive(Clone, Debug)]
pub struct RuntimeKeyStoreConfiguration {
    pub key_store_type: String,
    pub configuration: Value,
    pub redacted: bool,
}
