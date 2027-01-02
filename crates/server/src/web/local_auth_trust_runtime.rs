//! Shared serving lifecycle and the offline-input contract for future #577.
use super::management::local_auth_trust::replica::{
    OfflineLocalAuthTrustInputs, ReplicaTrustSyncError,
};
use super::AppState;
use crate::management::types::PolicyDocument;
use crate::policy::local_authentication::validate_local_auth_installation;

pub(crate) fn hardware_trust_required(policy: &PolicyDocument) -> Result<bool, String> {
    Ok(policy
        .try_effective_local_auth_policy()?
        .attested_hardware_key
        .enabled
        || policy.local_authentication.as_ref().is_some_and(|p| {
            let hw = &p.hardware;
            !hw.allowed_aaguids.is_empty()
                || hw.mds_snapshot_digest.is_some()
                || hw.minimum_mds_serial.is_some()
                || !hw.mds_trust_anchor_digests.is_empty()
                || !hw.attestation_trust_anchor_digests.is_empty()
                || !hw.crl_digests.is_empty()
        }))
}

impl AppState {
    /// Production startup and periodic/restart monitors share the API's RP and
    /// RC-8 semantics. Absent trust configuration cannot invent an observation.
    pub(crate) async fn synchronize_local_auth_trust(&self) -> anyhow::Result<()> {
        let policy = self.management.local_auth_runtime_policy.as_deref();
        let pure = match policy {
            Some(p) => p
                .try_effective_local_auth_policy()
                .map_err(anyhow::Error::msg)?,
            None => self.cfg.local_auth_policy.clone(),
        };
        validate_local_auth_installation(
            &pure,
            policy.is_some_and(|p| p.local_authentication.is_some()),
            self.runtime_authority.issuer_host(),
            self.issuer.as_str(),
            self.management.cfg.management_rp_id.as_deref(),
            self.management.cfg.rc8_totp_sha1_contract_confirmed,
        )?;
        let required = policy
            .map(hardware_trust_required)
            .transpose()
            .map_err(anyhow::Error::msg)?
            .unwrap_or(false);
        let Some(replica) = &self.management.local_auth_trust_replica else {
            anyhow::ensure!(!required, ReplicaTrustSyncError::NotConfigured);
            return Ok(());
        };
        let result = replica
            .sync_environment(
                &self.db_pool,
                self.environment_id,
                required,
                policy
                    .and_then(|p| p.local_authentication.as_ref())
                    .map(|p| &p.hardware),
                time::OffsetDateTime::now_utc().unix_timestamp(),
            )
            .await;
        if let Err(error) = result {
            if required {
                return Err(error.into());
            }
            // The replica evicts its cache on failure.
            // Optional trust unavailability must not stop unrelated sign-ins.
            tracing::warn!(target: "local_auth_trust", environment_id = %self.environment_id, error = %error, "optional offline trust unavailable");
            crate::metrics_integration::record_optional_local_auth_trust_failure();
        }
        Ok(())
    }

    /// Missing evidence closes the serving boundary while operators repair it.
    /// A permanent integrity or receipt failure still requires intervention.
    pub(crate) async fn refresh_local_auth_trust(&self) -> anyhow::Result<()> {
        if let Err(error) = self.synchronize_local_auth_trust().await {
            self.readiness.invalidate();
            if !error
                .downcast_ref::<ReplicaTrustSyncError>()
                .is_some_and(ReplicaTrustSyncError::retry_in_place)
            {
                return Err(error);
            }
            tracing::warn!(target: "local_auth_trust", environment_id = %self.environment_id,
                error = %error, "required trust unavailable, serving suspended until next successful sync");
            crate::metrics_integration::record_required_local_auth_trust_failure();
        }
        Ok(())
    }

    pub(super) fn local_auth_serving_ready(&self) -> bool {
        let Some(policy) = self.management.local_auth_runtime_policy.as_deref() else {
            return !self.cfg.local_auth_policy.attested_hardware_key.enabled;
        };
        match hardware_trust_required(policy) {
            Ok(false) => true,
            Ok(true) => self
                .management
                .local_auth_trust_replica
                .as_ref()
                .and_then(|r| r.cached_snapshot(self.environment_id))
                .is_some(),
            Err(_) => false,
        }
    }

    /// Every trust-bearing consumer performs a fresh consistent DB sync. The
    /// returned owned object rechecks current time inside its borrow-bound
    /// callback; an expired object cannot yield a usable Snapshot/Trust pair.
    pub async fn local_auth_trust_inputs(
        &self,
    ) -> Result<OfflineLocalAuthTrustInputs, ReplicaTrustSyncError> {
        if self.runtime_restart.is_requested() {
            return Err(ReplicaTrustSyncError::CacheUnavailable);
        }
        let policy = self
            .management
            .local_auth_runtime_policy
            .as_deref()
            .ok_or(ReplicaTrustSyncError::NotConfigured)?;
        validate_local_auth_installation(
            &policy.try_effective_local_auth_policy().map_err(|_| {
                ReplicaTrustSyncError::HardwarePinMismatch("invalid local authentication policy")
            })?,
            policy.local_authentication.is_some(),
            self.runtime_authority.issuer_host(),
            self.issuer.as_str(),
            self.management.cfg.management_rp_id.as_deref(),
            self.management.cfg.rc8_totp_sha1_contract_confirmed,
        )
        .map_err(|_| ReplicaTrustSyncError::HardwarePinMismatch("installation boundary"))?;
        let replica = self
            .management
            .local_auth_trust_replica
            .as_ref()
            .ok_or(ReplicaTrustSyncError::NotConfigured)?;
        replica
            .sync_serving_inputs(
                &self.db_pool,
                self.environment_id,
                hardware_trust_required(policy)
                    .map_err(|_| ReplicaTrustSyncError::HardwarePinMismatch("invalid policy"))?,
                policy.local_authentication.as_ref().map(|p| &p.hardware),
            )
            .await
            .map(|inputs| inputs.bind_runtime_restart(self.runtime_restart.clone()))
    }
}
