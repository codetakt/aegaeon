//! Explicitly provisioned, private persistent receipt outside the database's
//! restore lifecycle. This is an operator storage contract, not nonrollback
//! protection if the receipt itself is also restored, lost or tampered with.
use super::{EnvironmentTrustBundle, ReplicaTrustSyncError};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};
use uuid::Uuid;

const MAX_RECEIPT_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrlHighWater {
    crl_number: [u8; 20],
    sha256_digest: String,
    this_update_epoch_secs: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HighWater {
    pub revision: i64,
    pub mds_max_serial: u64,
    pub active_mds_serial: u64,
    pub active_mds_digest: Option<String>,
    pub trust_fingerprint: String,
    crls: BTreeMap<String, CrlHighWater>,
}

impl HighWater {
    pub(super) fn check(
        &self,
        bundle: &EnvironmentTrustBundle,
    ) -> Result<(), ReplicaTrustSyncError> {
        let active = bundle.state.active_mds_serial.unwrap_or(0);
        if bundle.state.revision < self.revision
            || bundle.state.mds_max_serial < self.mds_max_serial
            || active < self.active_mds_serial
            || (bundle.state.revision == self.revision
                && bundle.trust_fingerprint() != self.trust_fingerprint)
            || (active != 0
                && active == self.active_mds_serial
                && bundle.state.active_mds_digest != self.active_mds_digest)
        {
            return Err(ReplicaTrustSyncError::DurableHighWaterMismatch);
        }
        for crl in &bundle.active_crls {
            let key = format!("{}:{}", crl.purpose.as_db_str(), crl.issuer_der_sha256);
            if self.crls.get(&key).is_some_and(|previous| {
                crl.crl_number < previous.crl_number
                    || crl.this_update_epoch_secs < previous.this_update_epoch_secs
                    || (crl.crl_number == previous.crl_number
                        && crl.sha256_digest != previous.sha256_digest)
            }) {
                return Err(ReplicaTrustSyncError::DurableHighWaterMismatch);
            }
        }
        Ok(())
    }

    pub(super) fn advance(&self, bundle: &EnvironmentTrustBundle) -> Self {
        let mut crls = self.crls.clone();
        for crl in &bundle.active_crls {
            crls.insert(
                format!("{}:{}", crl.purpose.as_db_str(), crl.issuer_der_sha256),
                CrlHighWater {
                    crl_number: crl.crl_number,
                    sha256_digest: crl.sha256_digest.clone(),
                    this_update_epoch_secs: crl.this_update_epoch_secs,
                },
            );
        }
        Self {
            revision: bundle.state.revision,
            mds_max_serial: bundle.state.mds_max_serial,
            active_mds_serial: bundle.state.active_mds_serial.unwrap_or(0),
            active_mds_digest: bundle.state.active_mds_digest.clone(),
            trust_fingerprint: bundle.trust_fingerprint(),
            crls,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema_version: u32,
    replica_id: String,
    environments: BTreeMap<Uuid, HighWater>,
}

pub(super) struct Receipt {
    path: PathBuf,
    // Renaming the receipt must not replace the inode on which we hold a lock.
    _lock: File,
    document: Mutex<Document>,
}

fn private_parent(path: &Path) -> Result<&Path, ReplicaTrustSyncError> {
    let parent = path
        .parent()
        .filter(|p| p.is_absolute())
        .ok_or(ReplicaTrustSyncError::ReceiptUnavailable)?;
    let metadata =
        std::fs::symlink_metadata(parent).map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(ReplicaTrustSyncError::ReceiptUnavailable);
    }
    Ok(parent)
}

fn open_private(path: &Path) -> Result<File, ReplicaTrustSyncError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
    let metadata = file
        .metadata()
        .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX_RECEIPT_BYTES
    {
        return Err(ReplicaTrustSyncError::ReceiptUnavailable);
    }
    Ok(file)
}

fn read_document(path: &Path) -> Result<Document, ReplicaTrustSyncError> {
    let mut raw = Vec::new();
    open_private(path)?
        .take(MAX_RECEIPT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
    if raw.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(ReplicaTrustSyncError::ReceiptUnavailable);
    }
    let document: Document = crate::util::deserialize_json_without_duplicate_object_keys(&raw)
        .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
    if document.schema_version != 1
        || document
            .environments
            .values()
            .any(|hw| hw.revision < 1 || hw.active_mds_serial > hw.mds_max_serial)
    {
        return Err(ReplicaTrustSyncError::ReceiptUnavailable);
    }
    Ok(document)
}

impl Receipt {
    pub(super) fn open(path: &Path, replica_id: &str) -> Result<Self, ReplicaTrustSyncError> {
        private_parent(path)?;
        let document = read_document(path)?;
        if document.replica_id != replica_id {
            return Err(ReplicaTrustSyncError::ReceiptUnavailable);
        }
        let lock_path = path.with_file_name(format!(
            "{}.lock",
            path.file_name()
                .and_then(|x| x.to_str())
                .ok_or(ReplicaTrustSyncError::ReceiptUnavailable)?
        ));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(lock_path)
            .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
        let metadata = lock
            .metadata()
            .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(ReplicaTrustSyncError::ReceiptUnavailable);
        }
        lock.try_lock()
            .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
        // Re-read after acquiring the per-identity exclusive writer lock.
        if read_document(path)? != document {
            return Err(ReplicaTrustSyncError::ReceiptUnavailable);
        }
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
            document: Mutex::new(document),
        })
    }

    pub(super) fn check_and_advance(
        &self,
        environment: Uuid,
        bundle: &EnvironmentTrustBundle,
    ) -> Result<(), ReplicaTrustSyncError> {
        let mut document = self
            .document
            .lock()
            .map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
        if read_document(&self.path)? != *document {
            return Err(ReplicaTrustSyncError::ReceiptUnavailable);
        }
        let previous = document.environments.get(&environment).cloned();
        if let Some(previous) = &previous {
            previous.check(bundle)?;
        }
        let next = previous.unwrap_or_default().advance(bundle);
        let mut updated = document.clone();
        updated.environments.insert(environment, next);
        if updated != *document {
            self.persist(&updated)?;
            *document = updated;
        }
        Ok(())
    }

    fn persist(&self, document: &Document) -> Result<(), ReplicaTrustSyncError> {
        let parent = private_parent(&self.path)?;
        let raw =
            serde_json::to_vec(document).map_err(|_| ReplicaTrustSyncError::ReceiptUnavailable)?;
        if raw.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(ReplicaTrustSyncError::ReceiptUnavailable);
        }
        let temporary = parent.join(format!(".local-auth-trust-{}.tmp", Uuid::new_v4()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&raw)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &self.path)?;
            File::open(parent)?.sync_all()
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result.map_err(|_: std::io::Error| ReplicaTrustSyncError::ReceiptUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::store::RawTrustStateRow;
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};

    fn bundle(revision: i64, maximum: u64, active: Option<u64>) -> EnvironmentTrustBundle {
        EnvironmentTrustBundle {
            state: RawTrustStateRow {
                revision,
                mds_max_serial: maximum,
                active_mds_serial: active,
                active_mds_digest: active.map(|_| "a".repeat(64)),
            },
            anchors: Vec::new(),
            active_mds: None,
            active_crls: Vec::new(),
        }
    }

    #[test]
    fn staged_high_water_does_not_falsely_reject_older_active_snapshot() {
        let current = bundle(4, 20, Some(15));
        let high = HighWater::default().advance(&current);
        assert!(high.check(&current).is_ok());
        assert!(high.check(&bundle(5, 21, Some(15))).is_ok());
        assert_eq!(
            high.check(&bundle(5, 21, Some(14))),
            Err(ReplicaTrustSyncError::DurableHighWaterMismatch)
        );
        assert_eq!(
            high.check(&bundle(3, 20, Some(15))),
            Err(ReplicaTrustSyncError::DurableHighWaterMismatch)
        );
        assert_eq!(
            high.check(&bundle(5, 19, Some(15))),
            Err(ReplicaTrustSyncError::DurableHighWaterMismatch)
        );
    }

    #[test]
    fn receipt_ratchet_keeps_retired_issuer_numbers_and_rejects_forks() {
        use super::super::super::store::RawCrlRow;
        use crate::management::types::LocalAuthTrustPurpose;
        let mut current = bundle(1, 0, None);
        current.active_crls.push(RawCrlRow {
            id: Uuid::new_v4(),
            purpose: LocalAuthTrustPurpose::Attestation,
            issuer_der_sha256: "a".repeat(64),
            issuer_display: "issuer".to_string(),
            sha256_digest: "b".repeat(64),
            crl_der: Vec::new(),
            crl_number: [1; 20],
            issuer_chain_der: Vec::new(),
            this_update_epoch_secs: 100,
            next_update_epoch_secs: 1_000,
        });
        // Ratchet-only fixtures: DER authentication is a separate precondition.
        let retained = HighWater::default().advance(&current);
        let mut next = current.clone();
        next.state.revision = 2;
        assert!(retained.check(&next).is_ok());
        next.active_crls[0].crl_number = [0; 20];
        assert!(retained.check(&next).is_err());
        next.active_crls[0].crl_number = [1; 20];
        next.active_crls[0].sha256_digest = "c".repeat(64);
        assert!(retained.check(&next).is_err());
        next.active_crls[0].crl_number = [2; 20];
        next.active_crls[0].this_update_epoch_secs = 99;
        assert!(retained.check(&next).is_err());
        next.active_crls[0].this_update_epoch_secs = 101;
        assert!(retained.check(&next).is_ok());
        let retired = retained.advance(&bundle(2, 0, None));
        current.state.revision = 3;
        current.active_crls[0].crl_number = [0; 20];
        assert!(retired.check(&current).is_err());
    }

    #[test]
    fn receipt_survives_restart_and_refuses_missing_foreign_or_replaced_file() {
        let directory = std::env::temp_dir().join(format!("local-auth-receipt-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join("receipt.json");
        assert!(Receipt::open(&path, "node-a").is_err());
        let document = Document {
            schema_version: 1,
            replica_id: "node-a".to_string(),
            environments: BTreeMap::new(),
        };
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&serde_json::to_vec(&document).unwrap())
            .unwrap();
        drop(file);
        assert!(Receipt::open(&path, "foreign").is_err());
        let receipt = Receipt::open(&path, "node-a").unwrap();
        assert!(Receipt::open(&path, "node-a").is_err());
        let environment = Uuid::new_v4();
        receipt
            .check_and_advance(environment, &bundle(3, 5, Some(4)))
            .unwrap();
        drop(receipt);
        let restarted = Receipt::open(&path, "node-a").unwrap();
        assert!(restarted
            .check_and_advance(environment, &bundle(2, 5, Some(4)))
            .is_err());
        assert!(restarted
            .check_and_advance(environment, &bundle(4, 6, Some(5)))
            .is_ok());
        std::fs::remove_file(&path).unwrap();
        assert!(restarted
            .check_and_advance(environment, &bundle(5, 7, Some(6)))
            .is_err());
        drop(restarted);
        symlink(directory.join("absent"), &path).unwrap();
        assert!(Receipt::open(&path, "node-a").is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
