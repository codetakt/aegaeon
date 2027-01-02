//! `#314`-aligned management action registry identifiers for end-user local
//! authentication, offline FIDO MDS/CRL trust material, and `#315`-gated
//! operations (`#572`).
//!
//! Keeping these action definitions distinct from `REGISTRY_VERSION = 1` prevents
//! v1 `all_current_and_future` grants (which only acknowledged the 5 read-only
//! `inventory.*.read` actions) from implicitly expanding to mutation operations.

pub const LOCAL_AUTH_REGISTRY_TARGET_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalAuthManagementAction {
    PolicyUpdate,
    PolicyRelax,
    TrustAnchorsManage,
    MdsRefresh,
    CrlsRefresh,
    TrustRead,
    FactorsRead,
    FactorsRevoke,
    RecoveryRequestsRead,
    RecoveryPermitsIssue,
}

impl LocalAuthManagementAction {
    pub const ALL: [Self; 10] = [
        Self::PolicyUpdate,
        Self::PolicyRelax,
        Self::TrustAnchorsManage,
        Self::MdsRefresh,
        Self::CrlsRefresh,
        Self::TrustRead,
        Self::FactorsRead,
        Self::FactorsRevoke,
        Self::RecoveryRequestsRead,
        Self::RecoveryPermitsIssue,
    ];

    #[must_use]
    pub fn from_id(value: &str) -> Option<Self> {
        match value {
            "local_auth.policy.update" => Some(Self::PolicyUpdate),
            "local_auth.policy.relax" => Some(Self::PolicyRelax),
            "local_auth.trust_anchors.manage" => Some(Self::TrustAnchorsManage),
            "local_auth.mds.refresh" => Some(Self::MdsRefresh),
            "local_auth.crls.refresh" => Some(Self::CrlsRefresh),
            "local_auth.trust.read" => Some(Self::TrustRead),
            "local_auth.factors.read" => Some(Self::FactorsRead),
            "local_auth.factors.revoke" => Some(Self::FactorsRevoke),
            "local_auth.recovery_requests.read" => Some(Self::RecoveryRequestsRead),
            "local_auth.recovery_permits.issue" => Some(Self::RecoveryPermitsIssue),
            _ => None,
        }
    }

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::PolicyUpdate => "local_auth.policy.update",
            Self::PolicyRelax => "local_auth.policy.relax",
            Self::TrustAnchorsManage => "local_auth.trust_anchors.manage",
            Self::MdsRefresh => "local_auth.mds.refresh",
            Self::CrlsRefresh => "local_auth.crls.refresh",
            Self::TrustRead => "local_auth.trust.read",
            Self::FactorsRead => "local_auth.factors.read",
            Self::FactorsRevoke => "local_auth.factors.revoke",
            Self::RecoveryRequestsRead => "local_auth.recovery_requests.read",
            Self::RecoveryPermitsIssue => "local_auth.recovery_permits.issue",
        }
    }

    #[must_use]
    pub const fn resource_kind(self) -> &'static str {
        match self {
            Self::FactorsRead | Self::FactorsRevoke => "user",
            Self::PolicyUpdate
            | Self::PolicyRelax
            | Self::TrustAnchorsManage
            | Self::MdsRefresh
            | Self::CrlsRefresh
            | Self::TrustRead
            | Self::RecoveryRequestsRead
            | Self::RecoveryPermitsIssue => "environment",
        }
    }

    #[must_use]
    pub const fn requires_strong_step_up(self) -> bool {
        matches!(
            self,
            Self::PolicyRelax
                | Self::TrustAnchorsManage
                | Self::RecoveryRequestsRead
                | Self::RecoveryPermitsIssue
        )
    }

    #[must_use]
    pub const fn allows_service_principal_automation(self) -> bool {
        matches!(self, Self::MdsRefresh | Self::CrlsRefresh | Self::TrustRead)
    }
}
