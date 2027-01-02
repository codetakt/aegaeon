//! Serving lifecycle for fully reverified offline local-auth trust.
//! Database high-water rows survive process restarts; an explicitly provisioned
//! local receipt survives a database-only restore under its separate operator
//! storage contract. Restoring both stores is outside that guarantee.
use super::store::{load_full_trust_bundle_from_pool, EnvironmentTrustBundle};
use crate::local_auth_verifier::{Snapshot, Trust};
use crate::management::types::LocalAuthTrustPurpose;
use crate::policy::local_authentication::LocalAuthenticationHardwarePolicy;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;
mod receipt;

pub(crate) const LOCAL_AUTH_TRUST_SYNC_INTERVAL_SECS: u64 = 30;
pub(crate) const LOCAL_AUTH_TRUST_MAX_OBSERVATION_AGE_SECS: u64 = 90;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReplicaTrustSnapshot {
    pub revision: i64,
    pub trust_fingerprint: String,
    pub mds_max_serial: u64,
    pub active_mds_serial: Option<u64>,
    pub active_mds_digest: Option<String>,
    pub crl_set_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ReplicaTrustSyncError {
    #[error("local-auth serving trust identity, inventory or durable receipt is not configured")]
    NotConfigured,
    #[error("failed to load database trust bundle")]
    DatabaseLoad,
    #[error("inconsistent trust storage or malformed persisted data")]
    InvalidStorage,
    #[error("required trust material has expired")]
    ExpiredMaterial,
    #[error("not all expected replicas have fresh matching trust observations")]
    AgreementPending,
    #[error("failed to persist replica verification observation")]
    ObservationWrite,
    #[error("durable trust receipt unavailable, changed or not exclusively owned")]
    ReceiptUnavailable,
    #[error("database trust is below or conflicts with a retained high-water mark")]
    DurableHighWaterMismatch,
    #[error("trust cache unavailable or expired")]
    CacheUnavailable,
    #[error("detected MDS serial rollback (observed {observed}, high-water {high_water})")]
    SerialRollback { high_water: u64, observed: u64 },
    #[error("hardware policy requires active MDS trust anchors, MDS snapshot and offline CRLs")]
    MissingRequiredHardwareTrustMaterial,
    #[error("active offline CRL `{digest}` is expired or invalid")]
    ExpiredOrInvalidCrl { digest: String },
    #[error("active FIDO MDS snapshot `{digest}` (serial {serial}) is invalid")]
    StaleOrInvalidMdsSnapshot { serial: u64, digest: String },
    #[error("trust material disagrees with configurationDocument hardware pins: {0}")]
    HardwarePinMismatch(&'static str),
}

impl ReplicaTrustSyncError {
    fn from_response(error: &axum::response::Response) -> Self {
        if error.status() == axum::http::StatusCode::SERVICE_UNAVAILABLE {
            Self::DatabaseLoad
        } else {
            Self::InvalidStorage
        }
    }

    fn database(error: &sqlx::Error, operation: Self) -> Self {
        if crate::db::is_temporarily_unavailable(error) || matches!(error, sqlx::Error::PoolClosed)
        {
            operation
        } else {
            Self::InvalidStorage
        }
    }

    pub(crate) fn retry_in_place(&self) -> bool {
        matches!(
            self,
            Self::DatabaseLoad
                | Self::ObservationWrite
                | Self::AgreementPending
                | Self::MissingRequiredHardwareTrustMaterial
                | Self::ExpiredMaterial
                | Self::CacheUnavailable
        )
    }
}

#[derive(Clone)]
struct CachedTrust {
    verified: VerifiedReplicaTrustSnapshot,
    bundle: Arc<EnvironmentTrustBundle>,
    verified_at_epoch_secs: i64,
    valid_until_epoch_secs: i64,
    lease: Instant,
}

impl CachedTrust {
    fn is_current(&self, now: i64) -> bool {
        now >= self.verified_at_epoch_secs
            && now < self.valid_until_epoch_secs
            && Instant::now() < self.lease
    }
}

/// Owned inputs for #577. Trust-bearing Snapshot/Trust references are provided
/// only inside a closure after another current-time verification. The result
/// cannot borrow their temporary reference arrays. This is not a live ceremony.
#[derive(Clone)]
pub struct OfflineLocalAuthTrustInputs {
    cached: CachedTrust,
    replica: LocalAuthTrustReplica,
    environment_id: Uuid,
    runtime_restart: Option<crate::runtime_restart::RuntimeRestartState>,
}

impl OfflineLocalAuthTrustInputs {
    pub(crate) fn revision(&self) -> i64 {
        self.cached.bundle.state.revision
    }

    pub(crate) fn bind_runtime_restart(
        mut self,
        runtime: crate::runtime_restart::RuntimeRestartState,
    ) -> Self {
        self.runtime_restart = Some(runtime);
        self
    }

    /// Hardware consumers require an authenticated MDS snapshot.
    pub fn with_verified_hardware_trust<T>(
        &self,
        use_trust: impl for<'a> FnOnce(Snapshot<'a>, Trust<'a>) -> T,
    ) -> Result<T, ReplicaTrustSyncError> {
        self.with_verified_attestation_trust(|snapshot, trust| {
            snapshot
                .map(|snapshot| use_trust(snapshot, trust))
                .ok_or(ReplicaTrustSyncError::MissingRequiredHardwareTrustMaterial)
        })?
    }

    /// Compatibility name retains the hardware-only contract.
    pub fn with_verified_trust<T>(
        &self,
        use_trust: impl for<'a> FnOnce(Snapshot<'a>, Trust<'a>) -> T,
    ) -> Result<T, ReplicaTrustSyncError> {
        self.with_verified_hardware_trust(use_trust)
    }

    pub fn with_verified_attestation_trust<T>(
        &self,
        use_trust: impl for<'a> FnOnce(Option<Snapshot<'a>>, Trust<'a>) -> T,
    ) -> Result<T, ReplicaTrustSyncError> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if self
            .runtime_restart
            .as_ref()
            .is_some_and(crate::runtime_restart::RuntimeRestartState::is_requested)
            || !self.cached.is_current(now)
            || self.replica.cached_snapshot(self.environment_id).as_ref()
                != Some(&self.cached.verified)
        {
            return Err(ReplicaTrustSyncError::CacheUnavailable);
        }
        let bundle = &self.cached.bundle;
        let usable = super::store::validate_environment_trust_bundle(bundle, now)
            .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?;

        let roots: Vec<&[u8]> = bundle
            .active_anchors_for(LocalAuthTrustPurpose::Mds)
            .iter()
            .map(|a| a.certificate_der.as_slice())
            .collect();
        let crls: Vec<&[u8]> = bundle
            .active_crls_for(LocalAuthTrustPurpose::Mds)
            .iter()
            .map(|c| c.crl_der.as_slice())
            .collect();
        let mut att_roots: Vec<&[u8]> = bundle
            .active_anchors_for(LocalAuthTrustPurpose::Attestation)
            .iter()
            .map(|a| a.certificate_der.as_slice())
            .collect();
        let att_crls: Vec<&[u8]> = usable
            .iter()
            .filter(|row| row.purpose == LocalAuthTrustPurpose::Attestation)
            .map(|c| c.crl_der.as_slice())
            .collect();
        let snapshot = match &bundle.active_mds {
            Some(mds) => Some(
                Snapshot::verify(
                    &mds.compact_jws,
                    mds.serial.saturating_sub(1),
                    now,
                    Trust {
                        roots: &roots,
                        crls: &crls,
                    },
                )
                .ok_or(ReplicaTrustSyncError::CacheUnavailable)?,
            ),
            None => None,
        };
        // Snapshot owns decoded model roots. Copy the bounded certificates so
        // the callback can receive the Snapshot by value without a self-borrow.
        let model_roots: Vec<Vec<u8>> = match &snapshot {
            Some(snapshot) => snapshot
                .attestation_roots()
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect(),
            None => Vec::new(),
        };
        att_roots.extend(model_roots.iter().map(Vec::as_slice));
        Ok(use_trust(
            snapshot,
            Trust {
                roots: &att_roots,
                crls: &att_crls,
            },
        ))
    }
}

#[derive(Clone)]
pub struct LocalAuthTrustReplica {
    replica_id: String,
    expected: Arc<[String]>,
    high_water: Arc<RwLock<HashMap<Uuid, receipt::HighWater>>>,
    cached: Arc<RwLock<HashMap<Uuid, CachedTrust>>>,
    receipt: Option<Arc<receipt::Receipt>>,
    sync_gate: Arc<tokio::sync::Mutex<()>>,
}

impl LocalAuthTrustReplica {
    /// In-memory fixture only. Production requires a pre-provisioned receipt.
    #[cfg(test)]
    #[must_use]
    pub fn new(replica_id: impl Into<String>) -> Self {
        let replica_id = replica_id.into();
        Self {
            expected: Arc::from([replica_id.clone()]),
            replica_id,
            high_water: Arc::default(),
            cached: Arc::default(),
            receipt: None,
            sync_gate: Arc::default(),
        }
    }

    pub(crate) fn from_receipt(
        replica_id: &str,
        expected: &[String],
        path: &std::path::Path,
    ) -> Result<Self, ReplicaTrustSyncError> {
        let receipt = receipt::Receipt::open(path, replica_id)?;
        Ok(Self {
            replica_id: replica_id.to_string(),
            expected: Arc::from(expected),
            high_water: Arc::default(),
            cached: Arc::default(),
            receipt: Some(Arc::new(receipt)),
            sync_gate: Arc::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_expected(mut self, expected: &[String]) -> Self {
        self.expected = Arc::from(expected);
        self
    }

    #[must_use]
    pub fn replica_id(&self) -> &str {
        &self.replica_id
    }

    #[must_use]
    pub fn cached_snapshot(&self, environment_id: Uuid) -> Option<VerifiedReplicaTrustSnapshot> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cached = self.cached.read().ok()?.get(&environment_id).cloned()?;
        if cached.is_current(now) {
            Some(cached.verified)
        } else {
            self.evict_cached(environment_id);
            None
        }
    }

    /// Verify optional trust against the complete expected inventory. The
    /// serving adapter additionally enforces the environment's hardware mode.
    pub async fn sync_verified_inputs(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        hardware_pins: Option<&LocalAuthenticationHardwarePolicy>,
    ) -> Result<OfflineLocalAuthTrustInputs, ReplicaTrustSyncError> {
        self.sync_serving_inputs(pool, environment_id, false, hardware_pins)
            .await
    }

    pub(in crate::web) async fn sync_serving_inputs(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        required: bool,
        hardware_pins: Option<&LocalAuthenticationHardwarePolicy>,
    ) -> Result<OfflineLocalAuthTrustInputs, ReplicaTrustSyncError> {
        let cached = self
            .sync_current(
                pool,
                environment_id,
                required,
                hardware_pins,
                time::OffsetDateTime::now_utc().unix_timestamp(),
            )
            .await?;
        Ok(OfflineLocalAuthTrustInputs {
            replica: self.clone(),
            environment_id,
            cached,
            runtime_restart: None,
        })
    }

    pub async fn sync_environment(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        require_hardware_ready: bool,
        hardware_pins: Option<&LocalAuthenticationHardwarePolicy>,
        now_epoch_secs: i64,
    ) -> Result<VerifiedReplicaTrustSnapshot, ReplicaTrustSyncError> {
        self.sync_current(
            pool,
            environment_id,
            require_hardware_ready,
            hardware_pins,
            now_epoch_secs,
        )
        .await
        .map(|cached| cached.verified)
    }

    async fn sync_current(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        require_hardware_ready: bool,
        hardware_pins: Option<&LocalAuthenticationHardwarePolicy>,
        now_epoch_secs: i64,
    ) -> Result<CachedTrust, ReplicaTrustSyncError> {
        let sync_started = Instant::now();
        let _single_writer = self.sync_gate.lock().await;
        let result = self
            .sync_inner(
                pool,
                environment_id,
                require_hardware_ready,
                hardware_pins,
                now_epoch_secs,
                sync_started,
            )
            .await;
        if let Err(error) = &result {
            self.evict_cached(environment_id);
            // A locally verified observation must survive a wait for peers.
            // Invalidating it here would prevent the first two nodes converging.
            if !matches!(
                error,
                ReplicaTrustSyncError::AgreementPending
                    | ReplicaTrustSyncError::DatabaseLoad
                    | ReplicaTrustSyncError::ObservationWrite
            ) {
                if let Err(write) = sqlx::query("UPDATE aegaeon.environment_local_auth_replica_observations SET verified_ok=false, observed_at=clock_timestamp() WHERE environment_id=$1 AND replica_id=$2")
                    .bind(environment_id).bind(&self.replica_id).execute(pool).await {
                    tracing::warn!(target:"local_auth_trust", %environment_id, error = %write,
                        "failed to invalidate replica observation");
                }
            }
        }
        result
    }

    async fn sync_inner(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        require_hardware_ready: bool,
        hardware_pins: Option<&LocalAuthenticationHardwarePolicy>,
        now: i64,
        sync_started: Instant,
    ) -> Result<CachedTrust, ReplicaTrustSyncError> {
        let bundle = load_full_trust_bundle_from_pool(pool, environment_id, "replica-sync")
            .await
            .map_err(|error| ReplicaTrustSyncError::from_response(&error))?;
        self.check_high_water(pool, environment_id, &bundle).await?;
        let validation = super::store::validate_environment_trust_bundle(&bundle, now);
        let expired = super::store::record_bundle_metrics(
            &bundle,
            environment_id,
            now,
            validation.as_deref().ok(),
        );
        let usable = validation.map_err(|_| {
            if expired {
                ReplicaTrustSyncError::ExpiredMaterial
            } else {
                ReplicaTrustSyncError::ExpiredOrInvalidCrl {
                    digest: "bundle".to_string(),
                }
            }
        })?;
        if require_hardware_ready
            && (bundle.active_mds.is_none()
                || !usable
                    .iter()
                    .any(|row| row.purpose == LocalAuthTrustPurpose::Attestation))
        {
            return Err(ReplicaTrustSyncError::MissingRequiredHardwareTrustMaterial);
        }
        if let Some(pins) = hardware_pins {
            verify_hardware_pins(&bundle, &usable, pins)?;
        }
        let verified = self.advance_verified_generation(environment_id, &bundle)?;
        let until = bundle
            .active_mds
            .iter()
            .map(|m| m.next_update_epoch_secs)
            .chain(usable.iter().map(|c| c.next_update_epoch_secs))
            .chain(
                bundle
                    .anchors
                    .iter()
                    .filter(|a| a.status == "ACTIVE")
                    .map(|a| a.not_after_epoch_secs),
            )
            .min()
            .unwrap_or(i64::MAX)
            .min(
                now.saturating_add(
                    i64::try_from(LOCAL_AUTH_TRUST_SYNC_INTERVAL_SECS)
                        .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?,
                ),
            );
        if until <= now {
            return Err(ReplicaTrustSyncError::CacheUnavailable);
        }
        let mut entry = CachedTrust {
            verified: verified.clone(),
            bundle: Arc::new(bundle),
            verified_at_epoch_secs: now,
            valid_until_epoch_secs: until,
            lease: sync_started + Duration::from_secs(LOCAL_AUTH_TRUST_SYNC_INTERVAL_SECS),
        };
        let verification_clock = || {
            now.saturating_add(i64::try_from(sync_started.elapsed().as_secs()).unwrap_or(i64::MAX))
        };
        if !entry.is_current(verification_clock()) {
            return Err(ReplicaTrustSyncError::CacheUnavailable);
        }
        record_replica_observation(pool, environment_id, &self.replica_id, &verified).await?;
        let (agreement, remaining) = super::store::load_replica_agreement(
            pool,
            environment_id,
            &entry.bundle,
            &self.expected,
            true,
            "replica-sync",
        )
        .await
        .map_err(|error| ReplicaTrustSyncError::from_response(&error))?;
        if !agreement.all_replicas_agree {
            return Err(ReplicaTrustSyncError::AgreementPending);
        }
        entry.lease = entry
            .lease
            .min(sync_started + Duration::from_secs(remaining));
        if !entry.is_current(verification_clock()) {
            return Err(ReplicaTrustSyncError::CacheUnavailable);
        }
        self.cached
            .write()
            .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?
            .insert(environment_id, entry.clone());
        Ok(entry)
    }

    fn advance_verified_generation(
        &self,
        environment_id: Uuid,
        bundle: &EnvironmentTrustBundle,
    ) -> Result<VerifiedReplicaTrustSnapshot, ReplicaTrustSyncError> {
        if let Some(receipt) = &self.receipt {
            receipt.check_and_advance(environment_id, bundle)?;
        }
        let previous = self
            .high_water
            .read()
            .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?
            .get(&environment_id)
            .cloned()
            .unwrap_or_default();
        self.high_water
            .write()
            .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?
            .insert(environment_id, previous.advance(bundle));
        Ok(VerifiedReplicaTrustSnapshot {
            revision: bundle.state.revision,
            trust_fingerprint: bundle.trust_fingerprint(),
            mds_max_serial: bundle.state.mds_max_serial,
            active_mds_serial: bundle.state.active_mds_serial,
            active_mds_digest: bundle.state.active_mds_digest.clone(),
            crl_set_digest: bundle.crl_set_digest(),
        })
    }

    fn evict_cached(&self, environment_id: Uuid) {
        if let Ok(mut cached) = self.cached.write() {
            cached.remove(&environment_id);
        }
    }

    async fn check_high_water(
        &self,
        pool: &PgPool,
        environment_id: Uuid,
        bundle: &EnvironmentTrustBundle,
    ) -> Result<(), ReplicaTrustSyncError> {
        if let Some(high) = self
            .high_water
            .read()
            .map_err(|_| ReplicaTrustSyncError::CacheUnavailable)?
            .get(&environment_id)
        {
            high.check(bundle)?;
        }
        let row = sqlx::query("SELECT high_water_revision,high_water_mds_serial,high_water_active_mds_serial FROM aegaeon.environment_local_auth_replica_observations WHERE environment_id=$1 AND replica_id=$2")
            .bind(environment_id).bind(&self.replica_id).fetch_optional(pool).await.map_err(|e| ReplicaTrustSyncError::database(&e, ReplicaTrustSyncError::DatabaseLoad))?;
        if let Some(row) = row {
            let revision: i64 = row
                .try_get("high_water_revision")
                .map_err(|_| ReplicaTrustSyncError::InvalidStorage)?;
            let mds: i64 = row
                .try_get("high_water_mds_serial")
                .map_err(|_| ReplicaTrustSyncError::InvalidStorage)?;
            let active: i64 = row
                .try_get("high_water_active_mds_serial")
                .map_err(|_| ReplicaTrustSyncError::InvalidStorage)?;
            if bundle.state.revision < revision
                || i64::try_from(bundle.state.mds_max_serial)
                    .ok()
                    .is_none_or(|x| x < mds)
                || i64::try_from(bundle.state.active_mds_serial.unwrap_or(0))
                    .ok()
                    .is_none_or(|x| x < active)
            {
                return Err(ReplicaTrustSyncError::DurableHighWaterMismatch);
            }
        }
        Ok(())
    }
}

fn verify_hardware_pins(
    bundle: &EnvironmentTrustBundle,
    usable: &[&super::store::RawCrlRow],
    hw: &LocalAuthenticationHardwarePolicy,
) -> Result<(), ReplicaTrustSyncError> {
    if let Some(expected_mds) = &hw.mds_snapshot_digest {
        if bundle.state.active_mds_digest.as_ref() != Some(expected_mds) {
            return Err(ReplicaTrustSyncError::HardwarePinMismatch(
                "active MDS snapshot digest mismatch",
            ));
        }
    }
    if let Some(min_serial) = hw.minimum_mds_serial {
        if bundle.state.active_mds_serial.unwrap_or(0) < min_serial {
            return Err(ReplicaTrustSyncError::HardwarePinMismatch(
                "active MDS snapshot serial below minimumMdsSerial",
            ));
        }
    }
    let mds_anchors = bundle.active_anchors_for(LocalAuthTrustPurpose::Mds);
    for digest in &hw.mds_trust_anchor_digests {
        if !mds_anchors.iter().any(|a| &a.sha256_digest == digest) {
            return Err(ReplicaTrustSyncError::HardwarePinMismatch(
                "missing referenced mdsTrustAnchorDigests entry",
            ));
        }
    }
    let att_anchors = bundle.active_anchors_for(LocalAuthTrustPurpose::Attestation);
    for digest in &hw.attestation_trust_anchor_digests {
        if !att_anchors.iter().any(|a| &a.sha256_digest == digest) {
            return Err(ReplicaTrustSyncError::HardwarePinMismatch(
                "missing referenced attestationTrustAnchorDigests entry",
            ));
        }
    }
    for digest in &hw.crl_digests {
        if !usable.iter().any(|c| &c.sha256_digest == digest) {
            return Err(ReplicaTrustSyncError::HardwarePinMismatch(
                "missing referenced crlDigests entry",
            ));
        }
    }
    Ok(())
}

async fn record_replica_observation(
    pool: &PgPool,
    environment_id: Uuid,
    replica_id: &str,
    verified: &VerifiedReplicaTrustSnapshot,
) -> Result<(), ReplicaTrustSyncError> {
    let mds = i64::try_from(verified.mds_max_serial)
        .map_err(|_| ReplicaTrustSyncError::DurableHighWaterMismatch)?;
    let active = i64::try_from(verified.active_mds_serial.unwrap_or(0))
        .map_err(|_| ReplicaTrustSyncError::DurableHighWaterMismatch)?;
    let result = sqlx::query("INSERT INTO aegaeon.environment_local_auth_replica_observations
        (environment_id,replica_id,observed_revision,observed_trust_fingerprint,observed_mds_serial,observed_mds_digest,observed_crl_set_digest,verified_ok,observed_at,high_water_revision,high_water_mds_serial,high_water_active_mds_serial)
        VALUES ($1,$2,$3,$4,$5,$6,$7,true,clock_timestamp(),$3,$8,$9)
        ON CONFLICT (environment_id,replica_id) DO UPDATE SET
        observed_revision=EXCLUDED.observed_revision,observed_trust_fingerprint=EXCLUDED.observed_trust_fingerprint,
        observed_mds_serial=EXCLUDED.observed_mds_serial,observed_mds_digest=EXCLUDED.observed_mds_digest,
        observed_crl_set_digest=EXCLUDED.observed_crl_set_digest,verified_ok=true,observed_at=clock_timestamp(),
        high_water_revision=GREATEST(environment_local_auth_replica_observations.high_water_revision,EXCLUDED.high_water_revision),
        high_water_mds_serial=GREATEST(environment_local_auth_replica_observations.high_water_mds_serial,EXCLUDED.high_water_mds_serial),
        high_water_active_mds_serial=GREATEST(environment_local_auth_replica_observations.high_water_active_mds_serial,EXCLUDED.high_water_active_mds_serial)
        WHERE environment_local_auth_replica_observations.high_water_revision <= EXCLUDED.high_water_revision
          AND environment_local_auth_replica_observations.high_water_mds_serial <= EXCLUDED.high_water_mds_serial
          AND environment_local_auth_replica_observations.high_water_active_mds_serial <= EXCLUDED.high_water_active_mds_serial")
        .bind(environment_id).bind(replica_id).bind(verified.revision).bind(&verified.trust_fingerprint)
        .bind(verified.active_mds_serial.map(|_| active)).bind(&verified.active_mds_digest).bind(&verified.crl_set_digest).bind(mds).bind(active)
        .execute(pool).await.map_err(|e| ReplicaTrustSyncError::database(&e, ReplicaTrustSyncError::ObservationWrite))?;
    if result.rows_affected() != 1 {
        return Err(ReplicaTrustSyncError::DurableHighWaterMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::store::RawTrustStateRow;
    use super::*;

    #[test]
    fn cache_getter_rejects_epoch_expiration_clock_rollback_and_expired_monotonic_lease() {
        let replica = LocalAuthTrustReplica::new("node-a");
        let environment = Uuid::new_v4();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let verified = VerifiedReplicaTrustSnapshot {
            revision: 1,
            trust_fingerprint: "a".repeat(64),
            mds_max_serial: 0,
            active_mds_serial: None,
            active_mds_digest: None,
            crl_set_digest: "b".repeat(64),
        };
        let entry = CachedTrust {
            verified: verified.clone(),
            bundle: Arc::new(EnvironmentTrustBundle {
                state: RawTrustStateRow {
                    revision: 1,
                    mds_max_serial: 0,
                    active_mds_serial: None,
                    active_mds_digest: None,
                },
                anchors: Vec::new(),
                active_mds: None,
                active_crls: Vec::new(),
            }),
            verified_at_epoch_secs: now - 5,
            valid_until_epoch_secs: now + 100,
            lease: Instant::now() + Duration::from_secs(30),
        };
        replica
            .cached
            .write()
            .unwrap()
            .insert(environment, entry.clone());
        assert_eq!(replica.cached_snapshot(environment), Some(verified));
        for mutation in 0..3 {
            let mut invalid = entry.clone();
            match mutation {
                0 => invalid.valid_until_epoch_secs = now - 1,
                1 => invalid.verified_at_epoch_secs = now + 100,
                _ => invalid.lease = Instant::now() - Duration::from_secs(1),
            }
            replica
                .cached
                .write()
                .unwrap()
                .insert(environment, invalid.clone());
            assert!(replica.cached_snapshot(environment).is_none());
            assert!(replica.cached.read().unwrap().get(&environment).is_none());
            let inputs = OfflineLocalAuthTrustInputs {
                replica: replica.clone(),
                environment_id: environment,
                cached: invalid,
                runtime_restart: None,
            };
            assert!(inputs.with_verified_trust(|_, _| ()).is_err());
        }
    }
}
