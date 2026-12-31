use crate::upstream::{UpstreamClaimReleasePolicy, UpstreamLogoutRecoveryPolicy};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::web) struct UpstreamLogoutSession {
    pub(in crate::web) issuer: String,
    pub(in crate::web) end_session_endpoint: Option<String>,
    pub(in crate::web) back_channel: bool,
    pub(in crate::web) session_hint_claim: Option<String>,
    pub(in crate::web) session_hint_value: Option<String>,
    pub(in crate::web) recovery_policy: UpstreamLogoutRecoveryPolicy,
    pub(in crate::web) team_id: Option<uuid::Uuid>,
    pub(in crate::web) tenant_id: Option<uuid::Uuid>,
    pub(in crate::web) environment_id: Option<uuid::Uuid>,
    pub(in crate::web) connection_id: Option<uuid::Uuid>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::web) enum AuthenticationOrigin {
    #[default]
    Local,
    Upstream {
        connection_id: uuid::Uuid,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::web) struct AuthSession {
    pub(in crate::web) origin: Option<AuthenticationOrigin>,
    pub(in crate::web) user_id: String,
    pub(in crate::web) created_at_epoch_secs: u64,
    pub(in crate::web) auth_time_epoch_secs: u64,
    pub(in crate::web) expires_at_epoch_secs: u64,
    pub(in crate::web) acr: Option<String>,
    pub(in crate::web) amr: Option<Vec<String>>,
    pub(in crate::web) upstream_owner: Option<super::UpstreamOwner>,
    pub(in crate::web) original_authentication:
        Option<crate::organizations::authentication::OriginalAuthentication>,
    pub(in crate::web) local_authentication:
        Option<crate::local_credentials::LocalCredentialAuthority>,
    pub(in crate::web) claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub(in crate::web) upstream_logout: Option<UpstreamLogoutSession>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::web) struct AuthSessionTimes {
    pub(in crate::web) created_at_epoch_secs: u64,
    pub(in crate::web) auth_time_epoch_secs: u64,
}

impl AuthSessionTimes {
    pub(in crate::web) fn local(now_epoch_secs: u64) -> Self {
        Self {
            created_at_epoch_secs: now_epoch_secs,
            auth_time_epoch_secs: now_epoch_secs,
        }
    }

    pub(in crate::web) fn from_upstream(
        created_at_epoch_secs: u64,
        upstream_auth_time_epoch_secs: i64,
    ) -> Option<Self> {
        let auth_time_epoch_secs = u64::try_from(upstream_auth_time_epoch_secs).ok()?;
        if auth_time_epoch_secs > created_at_epoch_secs {
            return None;
        }
        Some(Self {
            created_at_epoch_secs,
            auth_time_epoch_secs,
        })
    }
}

#[derive(Default)]
pub(in crate::web) struct SessionAuthentication {
    pub origin: AuthenticationOrigin,
    pub local: Option<crate::local_credentials::LocalCredentialAuthority>,
    pub acr: Option<String>,
    pub amr: Option<Vec<String>>,
    pub claim_release_policy: Option<UpstreamClaimReleasePolicy>,
    pub upstream_logout: Option<UpstreamLogoutSession>,
    pub upstream_owner: Option<super::UpstreamOwner>,
    pub original: Option<crate::organizations::authentication::OriginalAuthentication>,
}
