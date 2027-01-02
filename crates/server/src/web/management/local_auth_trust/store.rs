use axum::{http::StatusCode, response::Response};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::local_auth_verifier::{
    inspect_and_authenticate_crl_der, inspect_structural_crl_der, inspect_trust_anchor_der,
    Snapshot, Trust,
};
use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::management::types::{
    CreateLocalAuthTrustAnchorRequest, LocalAuthCrlStatus, LocalAuthMdsSnapshotStatus,
    LocalAuthTrustAnchor, LocalAuthTrustPurpose, LocalAuthTrustStatusResponse, PolicyDocument,
    ReplicaDigestAgreementStatus, UploadLocalAuthCrlRequest, UploadLocalAuthMdsSnapshotRequest,
};
use crate::metrics_integration::{
    record_local_auth_trust_expiration, LocalAuthTrustExpirationSample,
    CRL_EXPIRY_WARNING_THRESHOLD_SECS, MDS_EXPIRY_WARNING_THRESHOLD_SECS,
};
use crate::web::management::http_errors::management_database_error;
use crate::web::management::{
    error_response, management_internal_error, sha256_hex,
    write_management_control_plane_audit_event, ManagementControlPlaneAuditEvent,
    ManagementEnvironmentScope,
};

mod retirement;
mod verification;
pub(crate) use verification::validate_environment_trust_bundle;

#[derive(Clone, Debug)]
pub(crate) struct RawTrustStateRow {
    pub(crate) revision: i64,
    pub(crate) mds_max_serial: u64,
    pub(crate) active_mds_digest: Option<String>,
    pub(crate) active_mds_serial: Option<u64>,
}

#[derive(Clone, Debug)]
pub(crate) struct RawAnchorRow {
    pub(crate) id: Uuid,
    pub(crate) environment_id: Uuid,
    pub(crate) purpose: LocalAuthTrustPurpose,
    pub(crate) label: String,
    pub(crate) sha256_digest: String,
    pub(crate) certificate_der: Vec<u8>,
    pub(crate) subject_der_sha256: String,
    pub(crate) spki_der_sha256: String,
    pub(crate) not_before_epoch_secs: i64,
    pub(crate) not_after_epoch_secs: i64,
    pub(crate) status: String,
    pub(crate) created_at: String,
    pub(crate) retired_at: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RawMdsRow {
    pub(crate) sha256_digest: String,
    pub(crate) serial: u64,
    pub(crate) next_update_epoch_secs: i64,
    pub(crate) model_count: u32,
    pub(crate) compact_jws: Vec<u8>,
    pub(crate) active: bool,
    pub(crate) staged_at: String,
    pub(crate) activated_at: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RawCrlRow {
    pub(crate) id: Uuid,
    pub(crate) purpose: LocalAuthTrustPurpose,
    pub(crate) issuer_der_sha256: String,
    pub(crate) issuer_display: String,
    pub(crate) sha256_digest: String,
    pub(crate) crl_der: Vec<u8>,
    pub(crate) crl_number: [u8; 20],
    pub(crate) issuer_chain_der: Vec<Vec<u8>>,
    pub(crate) this_update_epoch_secs: i64,
    pub(crate) next_update_epoch_secs: i64,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentTrustBundle {
    pub(crate) state: RawTrustStateRow,
    pub(crate) anchors: Vec<RawAnchorRow>,
    pub(crate) active_mds: Option<RawMdsRow>,
    pub(crate) active_crls: Vec<RawCrlRow>,
}

impl EnvironmentTrustBundle {
    pub(crate) fn active_anchors_for(&self, purpose: LocalAuthTrustPurpose) -> Vec<&RawAnchorRow> {
        self.anchors
            .iter()
            .filter(|a| a.status == "ACTIVE" && a.purpose == purpose)
            .collect()
    }

    pub(crate) fn active_crls_for(&self, purpose: LocalAuthTrustPurpose) -> Vec<&RawCrlRow> {
        self.active_crls
            .iter()
            .filter(|c| c.purpose == purpose)
            .collect()
    }

    pub(crate) fn crl_set_digest(&self) -> String {
        let mut items: Vec<String> = self
            .active_crls
            .iter()
            .map(|c| {
                format!(
                    "{}:{}:{}",
                    c.purpose.as_db_str(),
                    c.issuer_der_sha256,
                    c.sha256_digest
                )
            })
            .collect();
        items.sort();
        sha256_hex(items.join("|").as_bytes())
    }

    pub(crate) fn trust_fingerprint(&self) -> String {
        let mut anchors: Vec<String> = self
            .anchors
            .iter()
            .filter(|a| a.status == "ACTIVE")
            .map(|a| format!("{}:{}", a.purpose.as_db_str(), a.sha256_digest))
            .collect();
        anchors.sort();
        let canonical = format!(
            "rev={};max_serial={};active_mds={}:{};anchors=[{}];crls={}",
            self.state.revision,
            self.state.mds_max_serial,
            self.state.active_mds_serial.unwrap_or(0),
            self.state.active_mds_digest.as_deref().unwrap_or("none"),
            anchors.join(","),
            self.crl_set_digest(),
        );
        sha256_hex(canonical.as_bytes())
    }
}

fn encode_digest_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_epoch_rfc3339(epoch_secs: i64) -> String {
    let dt = OffsetDateTime::from_unix_timestamp(epoch_secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

pub(crate) async fn ensure_and_lock_trust_state(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    request_id: &str,
) -> Result<RawTrustStateRow, Response> {
    let db_err = |e| management_database_error(request_id, &e, "Failed to lock trust state");
    sqlx::query(
        "INSERT INTO aegaeon.environment_local_auth_trust_state(environment_id)
         VALUES ($1) ON CONFLICT (environment_id) DO NOTHING",
    )
    .bind(environment_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;

    let row = sqlx::query(
        "SELECT revision, mds_max_serial, active_mds_digest, active_mds_serial
         FROM aegaeon.environment_local_auth_trust_state
         WHERE environment_id = $1
         FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    decode_trust_state_row(&row, request_id)
}

fn decode_trust_state_row(
    row: &sqlx::postgres::PgRow,
    request_id: &str,
) -> Result<RawTrustStateRow, Response> {
    let revision: i64 = row
        .try_get("revision")
        .map_err(|_| management_internal_error(request_id, "Invalid trust revision"))?;
    let max_serial_i64: i64 = row
        .try_get("mds_max_serial")
        .map_err(|_| management_internal_error(request_id, "Invalid MDS max serial"))?;
    let active_mds_digest: Option<String> = row
        .try_get("active_mds_digest")
        .map_err(|_| management_internal_error(request_id, "Invalid active MDS digest"))?;
    let active_serial_i64: Option<i64> = row
        .try_get("active_mds_serial")
        .map_err(|_| management_internal_error(request_id, "Invalid active MDS serial"))?;
    Ok(RawTrustStateRow {
        revision,
        mds_max_serial: u64::try_from(max_serial_i64)
            .map_err(|_| management_internal_error(request_id, "Negative MDS max serial"))?,
        active_mds_digest,
        active_mds_serial: active_serial_i64
            .map(|v| {
                u64::try_from(v)
                    .map_err(|_| management_internal_error(request_id, "Negative active serial"))
            })
            .transpose()?,
    })
}

async fn load_trust_state_on<'e, E>(
    executor: E,
    environment_id: Uuid,
    locked_state: Option<RawTrustStateRow>,
    request_id: &str,
) -> Result<RawTrustStateRow, Response>
where
    E: Executor<'e, Database = Postgres>,
{
    match locked_state {
        Some(s) => Ok(s),
        None => {
            let row = sqlx::query(
                "SELECT revision, mds_max_serial, active_mds_digest, active_mds_serial
                 FROM aegaeon.environment_local_auth_trust_state
                 WHERE environment_id = $1",
            )
            .bind(environment_id)
            .fetch_optional(executor)
            .await
            .map_err(|e| management_database_error(request_id, &e, "Failed to read trust state"))?;
            match row {
                Some(r) => decode_trust_state_row(&r, request_id),
                None => Ok(RawTrustStateRow {
                    revision: 1,
                    mds_max_serial: 0,
                    active_mds_digest: None,
                    active_mds_serial: None,
                }),
            }
        }
    }
}

async fn load_trust_anchors_on<'e, E>(
    executor: E,
    environment_id: Uuid,
    request_id: &str,
) -> Result<Vec<RawAnchorRow>, Response>
where
    E: Executor<'e, Database = Postgres>,
{
    let anchor_rows = sqlx::query(
        r#"SELECT
             id, environment_id, purpose, label, sha256_digest, certificate_der,
             subject_der_sha256, spki_der_sha256, not_before_epoch_secs, not_after_epoch_secs,
             status,
             to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at,
             to_char(retired_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS retired_at
           FROM aegaeon.environment_local_auth_trust_anchors
           WHERE environment_id = $1
           ORDER BY created_at ASC, id ASC"#,
    )
    .bind(environment_id)
    .fetch_all(executor)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read trust anchors"))?;

    let mut anchors = Vec::with_capacity(anchor_rows.len());
    for row in anchor_rows {
        let purpose_str: String = row
            .try_get("purpose")
            .map_err(|_| management_internal_error(request_id, "Invalid anchor purpose"))?;
        let purpose = LocalAuthTrustPurpose::from_db_str(&purpose_str)
            .ok_or_else(|| management_internal_error(request_id, "Unknown anchor purpose"))?;
        anchors.push(RawAnchorRow {
            id: row
                .try_get("id")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor id"))?,
            environment_id: row
                .try_get("environment_id")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor env"))?,
            purpose,
            label: row
                .try_get("label")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor label"))?,
            sha256_digest: row
                .try_get("sha256_digest")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor digest"))?,
            certificate_der: row
                .try_get("certificate_der")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor cert"))?,
            subject_der_sha256: row
                .try_get("subject_der_sha256")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor subject"))?,
            spki_der_sha256: row
                .try_get("spki_der_sha256")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor spki"))?,
            not_before_epoch_secs: row
                .try_get("not_before_epoch_secs")
                .map_err(|_| management_internal_error(request_id, "Invalid not_before"))?,
            not_after_epoch_secs: row
                .try_get("not_after_epoch_secs")
                .map_err(|_| management_internal_error(request_id, "Invalid not_after"))?,
            status: row
                .try_get("status")
                .map_err(|_| management_internal_error(request_id, "Invalid anchor status"))?,
            created_at: row
                .try_get("created_at")
                .map_err(|_| management_internal_error(request_id, "Invalid created_at"))?,
            retired_at: row
                .try_get("retired_at")
                .map_err(|_| management_internal_error(request_id, "Invalid retired_at"))?,
        });
    }
    Ok(anchors)
}

pub(crate) async fn load_full_trust_bundle_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    lock_state: bool,
    request_id: &str,
) -> Result<EnvironmentTrustBundle, Response> {
    let locked = if lock_state {
        Some(ensure_and_lock_trust_state(tx, environment_id, request_id).await?)
    } else {
        None
    };
    let state = load_trust_state_on(&mut **tx, environment_id, locked, request_id).await?;
    let anchors = load_trust_anchors_on(&mut **tx, environment_id, request_id).await?;
    let active_mds = load_active_mds_on(&mut **tx, environment_id, request_id).await?;
    let active_crls = load_active_crls_on(&mut **tx, environment_id, request_id).await?;
    let bundle = EnvironmentTrustBundle {
        state,
        anchors,
        active_mds,
        active_crls,
    };
    verification::validate_state_metadata(&bundle)
        .map_err(|message| management_internal_error(request_id, message))?;
    Ok(bundle)
}

pub(crate) async fn load_full_trust_bundle_from_pool(
    pool: &PgPool,
    environment_id: Uuid,
    request_id: &str,
) -> Result<EnvironmentTrustBundle, Response> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool)
            .await
            .map_err(|e| {
                management_database_error(
                    request_id,
                    &e,
                    "Failed to acquire trust snapshot connection",
                )
            })?;
    let result = async {
        let mut tx = connection.begin().await.map_err(|e| {
            management_database_error(request_id, &e, "Failed to begin trust snapshot")
        })?;
        // No data query precedes the isolation statement. Admission-owned
        // cleanup retains the connection until commit or rollback is settled.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                management_database_error(request_id, &e, "Failed to set trust snapshot isolation")
            })?;
        let bundle =
            load_full_trust_bundle_in_tx(&mut tx, environment_id, false, request_id).await?;
        tx.commit().await.map_err(|e| {
            management_database_error(request_id, &e, "Failed to complete trust snapshot")
        })?;
        Ok(bundle)
    }
    .await;
    connection.release().await;
    result
}

async fn load_active_mds_on<'e, E>(
    executor: E,
    environment_id: Uuid,
    request_id: &str,
) -> Result<Option<RawMdsRow>, Response>
where
    E: Executor<'e, Database = Postgres>,
{
    let row = sqlx::query(
        r#"SELECT
             sha256_digest, serial, next_update_epoch_secs, model_count, compact_jws, active,
             to_char(staged_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS staged_at,
             to_char(activated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS activated_at
           FROM aegaeon.environment_local_auth_mds_snapshots
           WHERE environment_id = $1 AND active = true"#,
    )
    .bind(environment_id)
    .fetch_optional(executor)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read active MDS snapshot"))?;
    row.map(|r| decode_mds_row(&r, request_id)).transpose()
}

fn decode_mds_row(row: &sqlx::postgres::PgRow, request_id: &str) -> Result<RawMdsRow, Response> {
    let serial_i64: i64 = row
        .try_get("serial")
        .map_err(|_| management_internal_error(request_id, "Invalid MDS serial"))?;
    let model_count_i32: i32 = row
        .try_get("model_count")
        .map_err(|_| management_internal_error(request_id, "Invalid MDS model count"))?;
    Ok(RawMdsRow {
        sha256_digest: row
            .try_get("sha256_digest")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS digest"))?,
        serial: u64::try_from(serial_i64)
            .map_err(|_| management_internal_error(request_id, "Negative MDS serial"))?,
        next_update_epoch_secs: row
            .try_get("next_update_epoch_secs")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS next_update"))?,
        model_count: u32::try_from(model_count_i32)
            .map_err(|_| management_internal_error(request_id, "Negative MDS model count"))?,
        compact_jws: row
            .try_get("compact_jws")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS JWS"))?,
        active: row
            .try_get("active")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS active flag"))?,
        staged_at: row
            .try_get("staged_at")
            .map_err(|_| management_internal_error(request_id, "Invalid staged_at"))?,
        activated_at: row
            .try_get("activated_at")
            .map_err(|_| management_internal_error(request_id, "Invalid activated_at"))?,
    })
}

async fn load_active_crls_on<'e, E>(
    executor: E,
    environment_id: Uuid,
    request_id: &str,
) -> Result<Vec<RawCrlRow>, Response>
where
    E: Executor<'e, Database = Postgres>,
{
    let rows = sqlx::query(
        "SELECT id, purpose, issuer_der_sha256, issuer_display, sha256_digest, crl_der,
                this_update_epoch_secs, next_update_epoch_secs, crl_number, issuer_chain_der
         FROM aegaeon.environment_local_auth_crls
         WHERE environment_id = $1 AND active = true
         ORDER BY purpose ASC, issuer_der_sha256 ASC",
    )
    .bind(environment_id)
    .fetch_all(executor)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to read active CRLs"))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let purpose_str: String = row
            .try_get("purpose")
            .map_err(|_| management_internal_error(request_id, "Invalid CRL purpose"))?;
        let purpose = LocalAuthTrustPurpose::from_db_str(&purpose_str)
            .ok_or_else(|| management_internal_error(request_id, "Unknown CRL purpose"))?;
        let number: Vec<u8> = row
            .try_get("crl_number")
            .map_err(|_| management_internal_error(request_id, "Invalid CRL number"))?;
        out.push(RawCrlRow {
            crl_number: number
                .try_into()
                .map_err(|_| management_internal_error(request_id, "Invalid CRL number length"))?,
            issuer_chain_der: row
                .try_get("issuer_chain_der")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL issuer chain"))?,
            id: row
                .try_get("id")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL id"))?,
            purpose,
            issuer_der_sha256: row
                .try_get("issuer_der_sha256")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL issuer hash"))?,
            issuer_display: row
                .try_get("issuer_display")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL issuer"))?,
            sha256_digest: row
                .try_get("sha256_digest")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL digest"))?,
            crl_der: row
                .try_get("crl_der")
                .map_err(|_| management_internal_error(request_id, "Invalid CRL DER"))?,
            this_update_epoch_secs: row
                .try_get("this_update_epoch_secs")
                .map_err(|_| management_internal_error(request_id, "Invalid thisUpdate"))?,
            next_update_epoch_secs: row
                .try_get("next_update_epoch_secs")
                .map_err(|_| management_internal_error(request_id, "Invalid nextUpdate"))?,
        });
    }
    Ok(out)
}

pub(crate) fn anchor_to_dto(row: &RawAnchorRow) -> LocalAuthTrustAnchor {
    LocalAuthTrustAnchor {
        id: row.id.to_string(),
        environment_id: row.environment_id.to_string(),
        purpose: row.purpose,
        label: row.label.clone(),
        sha256_digest: row.sha256_digest.clone(),
        subject_der_sha256: row.subject_der_sha256.clone(),
        spki_der_sha256: row.spki_der_sha256.clone(),
        not_before_epoch_secs: row.not_before_epoch_secs,
        not_after_epoch_secs: row.not_after_epoch_secs,
        status: row.status.clone(),
        created_at: row.created_at.clone(),
        retired_at: row.retired_at.clone(),
    }
}

pub(crate) fn build_mds_status(
    mds: &RawMdsRow,
    bundle: &EnvironmentTrustBundle,
    now_epoch_secs: i64,
) -> LocalAuthMdsSnapshotStatus {
    let mds_roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    let mds_crls: Vec<&[u8]> = bundle
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|c| c.crl_der.as_slice())
        .collect();
    let previous = mds.serial.saturating_sub(1);
    let signer_valid = !mds_roots.is_empty()
        && Snapshot::verify(
            &mds.compact_jws,
            previous,
            now_epoch_secs,
            Trust {
                roots: &mds_roots,
                crls: &mds_crls,
            },
        )
        .is_some_and(|verified| {
            verified.serial() == mds.serial
                && encode_digest_hex(&verified.digest()) == mds.sha256_digest
                && verified.next_update_epoch_secs() == mds.next_update_epoch_secs
                && verified.model_count() == mds.model_count as usize
        });
    let seconds_until_stale = mds.next_update_epoch_secs.saturating_sub(now_epoch_secs);
    let stale = seconds_until_stale <= 0 || !signer_valid;
    let warning_threshold_reached =
        stale || seconds_until_stale <= MDS_EXPIRY_WARNING_THRESHOLD_SECS;

    LocalAuthMdsSnapshotStatus {
        serial: mds.serial,
        digest: mds.sha256_digest.clone(),
        next_update_epoch_secs: mds.next_update_epoch_secs,
        next_update: format_epoch_rfc3339(mds.next_update_epoch_secs),
        seconds_until_stale,
        warning_threshold_reached,
        stale,
        signer_valid,
        model_count: mds.model_count,
        active: mds.active,
        staged_at: mds.staged_at.clone(),
        activated_at: mds.activated_at.clone(),
    }
}

pub(crate) fn build_crl_statuses(
    bundle: &EnvironmentTrustBundle,
    now_epoch_secs: i64,
) -> Vec<LocalAuthCrlStatus> {
    bundle
        .active_crls
        .iter()
        .map(|crl| {
            let seconds_until_expired = crl.next_update_epoch_secs.saturating_sub(now_epoch_secs);
            let expired = seconds_until_expired <= 0 || now_epoch_secs < crl.this_update_epoch_secs;
            let warning_threshold_reached =
                expired || seconds_until_expired <= CRL_EXPIRY_WARNING_THRESHOLD_SECS;
            LocalAuthCrlStatus {
                id: crl.id.to_string(),
                purpose: crl.purpose,
                issuer: crl.issuer_display.clone(),
                issuer_der_sha256: crl.issuer_der_sha256.clone(),
                digest: crl.sha256_digest.clone(),
                crl_number: crl_number_decimal(&crl.crl_number),
                this_update_epoch_secs: crl.this_update_epoch_secs,
                this_update: format_epoch_rfc3339(crl.this_update_epoch_secs),
                next_update_epoch_secs: crl.next_update_epoch_secs,
                next_update: format_epoch_rfc3339(crl.next_update_epoch_secs),
                seconds_until_expired,
                warning_threshold_reached,
                expired,
            }
        })
        .collect()
}

/// Report expiration even on failed refresh. Only an actual expired deadline
/// can classify an otherwise invalid bundle as repairable in place.
pub(super) fn record_bundle_metrics(
    bundle: &EnvironmentTrustBundle,
    environment_id: Uuid,
    now: i64,
    usable: Option<&[&RawCrlRow]>,
) -> bool {
    let monitored;
    let rows = if let Some(rows) = usable {
        rows
    } else {
        monitored = verification::monitored_crls(bundle, now);
        &monitored
    };
    let remaining = rows
        .iter()
        .map(|c| c.next_update_epoch_secs.saturating_sub(now))
        .min();
    let mds = bundle.active_mds.as_ref();
    let mds_remaining = mds.map(|m| m.next_update_epoch_secs.saturating_sub(now));
    let mds_expired = mds_remaining.is_some_and(|seconds| seconds <= 0);
    let crl_expired = remaining.is_some_and(|seconds| seconds <= 0);
    record_local_auth_trust_expiration(
        environment_id,
        LocalAuthTrustExpirationSample {
            mds_serial: mds.map(|m| m.serial),
            mds_seconds_until_stale: mds_remaining,
            mds_stale: mds_expired
                || (usable.is_none()
                    && mds.is_some_and(|m| build_mds_status(m, bundle, now).stale)),
            crl_min_seconds_until_expired: remaining,
            crl_any_expired: crl_expired,
        },
    );
    mds_expired
        || crl_expired
        || bundle
            .anchors
            .iter()
            .any(|a| a.status == "ACTIVE" && a.not_after_epoch_secs < now)
}

pub(crate) async fn compute_status_response(
    pool: &PgPool,
    environment_id: Uuid,
    step_up_active: bool,
    expected_replica_ids: &[String],
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<LocalAuthTrustStatusResponse, Response> {
    let bundle = load_full_trust_bundle_from_pool(pool, environment_id, request_id).await?;
    let active_policy =
        crate::web::management::configuration_version_store::load_environment_policy_document(
            pool,
            environment_id,
            request_id,
        )
        .await?;
    let ack_flag = active_policy
        .try_effective_local_auth_policy()
        .map_err(|_| management_internal_error(request_id, "Invalid local authentication policy"))?
        .recovery_lockout
        .acknowledge_no_recovery_path;
    let mut hygiene_warnings = Vec::new();
    if step_up_active && ack_flag {
        hygiene_warnings.push(
            "policy.localAuthentication.recovery.acknowledgeNoRecoveryPath is true while #315 management step-up is active; this flag has no enforcement effect and should be cleared".to_string(),
        );
    }

    let trust_fingerprint = bundle.trust_fingerprint();
    let active_mds_status = bundle
        .active_mds
        .as_ref()
        .map(|mds| build_mds_status(mds, &bundle, now_epoch_secs));
    let active_crls = build_crl_statuses(&bundle, now_epoch_secs);

    let validation = validate_environment_trust_bundle(&bundle, now_epoch_secs);
    record_bundle_metrics(
        &bundle,
        environment_id,
        now_epoch_secs,
        validation.as_deref().ok(),
    );

    let (replica_digest_agreement, _) = load_replica_agreement(
        pool,
        environment_id,
        &bundle,
        expected_replica_ids,
        validation.is_ok(),
        request_id,
    )
    .await?;

    Ok(LocalAuthTrustStatusResponse {
        environment_id: environment_id.to_string(),
        revision: bundle.state.revision,
        trust_fingerprint: trust_fingerprint.clone(),
        mds_max_serial: bundle.state.mds_max_serial,
        management_step_up_active: step_up_active,
        acknowledge_no_recovery_path_active: !step_up_active && ack_flag,
        active_mds_snapshot: active_mds_status,
        active_crls,
        replica_digest_agreement,

        hygiene_warnings,
    })
}

#[derive(Clone, Copy)]
pub(super) struct TrustMutationContext<'a> {
    pub(super) scope: ManagementEnvironmentScope,
    pub(super) administrator_id: Uuid,
    pub(super) reason: &'a str,
    pub(super) now_epoch_secs: i64,
    pub(super) request_id: &'a str,
}

fn validated_crls<'a>(
    bundle: &'a EnvironmentTrustBundle,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<Vec<&'a RawCrlRow>, Response> {
    validate_environment_trust_bundle(bundle, now_epoch_secs).map_err(|message| {
        error_response(
            StatusCode::CONFLICT,
            "invalid_offline_trust_bundle",
            message,
            None,
            Some(request_id),
        )
    })
}

/// Fail-closed check invoked inside `activate` and `PATCH /policy` whenever
/// `attestedHardwareKey` is enabled: verifies active pinned MDS trust anchors,
/// active non-stale cryptographically valid MDS snapshot, active non-expired
/// offline CRLs, and all digest/serial pins in `policy.localAuthentication.hardware`.
pub(in crate::web::management) async fn ensure_hardware_policy_trust_ready_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    candidate_policy: &PolicyDocument,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<(), Response> {
    if !crate::web::local_auth_trust_runtime::hardware_trust_required(candidate_policy)
        .map_err(|_| management_internal_error(request_id, "Invalid local authentication policy"))?
    {
        return Ok(());
    }
    let bundle = load_full_trust_bundle_in_tx(tx, environment_id, true, request_id).await?;
    let mds_anchors = bundle.active_anchors_for(LocalAuthTrustPurpose::Mds);
    if mds_anchors.is_empty() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_mds_trust_anchors",
            "attestedHardwareKey cannot be activated without at least one ACTIVE pinned MDS trust anchor",
            None,
            Some(request_id),
        ));
    }
    let Some(active_mds) = &bundle.active_mds else {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_active_mds_snapshot",
            "attestedHardwareKey cannot be activated without an ACTIVE verified FIDO MDS v3.1 snapshot",
            None,
            Some(request_id),
        ));
    };
    let mds_crls = bundle.active_crls_for(LocalAuthTrustPurpose::Mds);
    let att_crls = bundle.active_crls_for(LocalAuthTrustPurpose::Attestation);
    if mds_crls.is_empty() || att_crls.is_empty() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_offline_crls",
            "attestedHardwareKey requires ACTIVE offline MDS and attestation CRLs",
            None,
            Some(request_id),
        ));
    }
    let usable = validated_crls(&bundle, now_epoch_secs, request_id)?;

    if !usable
        .iter()
        .any(|row| row.purpose == LocalAuthTrustPurpose::Attestation)
    {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_offline_crls",
            "No usable attestation CRL remains",
            None,
            Some(request_id),
        ));
    }
    if let Some(hw) = candidate_policy
        .local_authentication
        .as_ref()
        .map(|la| &la.hardware)
    {
        ensure_candidate_hardware_pins_match(&bundle, &usable, active_mds, hw, request_id)?;
    }
    Ok(())
}

fn ensure_candidate_hardware_pins_match(
    bundle: &EnvironmentTrustBundle,
    usable: &[&RawCrlRow],
    active_mds: &RawMdsRow,
    hw: &crate::policy::local_authentication::LocalAuthenticationHardwarePolicy,
    request_id: &str,
) -> Result<(), Response> {
    if let Some(expected_digest) = &hw.mds_snapshot_digest {
        if &active_mds.sha256_digest != expected_digest {
            return Err(error_response(
                StatusCode::CONFLICT,
                "mds_digest_mismatch",
                "Active MDS snapshot digest does not match localAuthentication.hardware.mdsSnapshotDigest",
                None,
                Some(request_id),
            ));
        }
    }
    if let Some(min_serial) = hw.minimum_mds_serial {
        if active_mds.serial < min_serial {
            return Err(error_response(
                StatusCode::CONFLICT,
                "mds_serial_below_minimum",
                "Active MDS snapshot serial is below localAuthentication.hardware.minimumMdsSerial",
                None,
                Some(request_id),
            ));
        }
    }
    let mds_anchors = bundle.active_anchors_for(LocalAuthTrustPurpose::Mds);
    for digest in &hw.mds_trust_anchor_digests {
        if !mds_anchors.iter().any(|a| &a.sha256_digest == digest) {
            return Err(error_response(
                StatusCode::CONFLICT,
                "missing_referenced_mds_trust_anchor",
                "Referenced mdsTrustAnchorDigests entry is not ACTIVE in this Environment",
                None,
                Some(request_id),
            ));
        }
    }
    let att_anchors = bundle.active_anchors_for(LocalAuthTrustPurpose::Attestation);
    for digest in &hw.attestation_trust_anchor_digests {
        if !att_anchors.iter().any(|a| &a.sha256_digest == digest) {
            return Err(error_response(
                StatusCode::CONFLICT,
                "missing_referenced_attestation_trust_anchor",
                "Referenced attestationTrustAnchorDigests entry is not ACTIVE in this Environment",
                None,
                Some(request_id),
            ));
        }
    }
    for digest in &hw.crl_digests {
        if !usable.iter().any(|c| &c.sha256_digest == digest) {
            return Err(error_response(
                StatusCode::CONFLICT,
                "missing_referenced_crl",
                "Referenced crlDigests entry is not ACTIVE in this Environment",
                None,
                Some(request_id),
            ));
        }
    }
    Ok(())
}

fn validate_and_decode_trust_anchor_request<'a>(
    req: &'a CreateLocalAuthTrustAnchorRequest,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<
    (
        &'a str,
        Vec<u8>,
        crate::local_auth_verifier::VerifiedTrustAnchorInfo,
    ),
    Response,
> {
    let label = req.label.trim();
    if label.is_empty() || label.len() > 256 || label.chars().any(char::is_control) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "label must be a non-empty string up to 256 bytes without control characters",
            None,
            Some(request_id),
        ));
    }
    let der = STANDARD
        .decode(req.certificate_der_base64.trim())
        .map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "certificateDerBase64 must be valid standard Base64",
                None,
                Some(request_id),
            )
        })?;
    let verified = inspect_trust_anchor_der(&der, now_epoch_secs).ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_trust_anchor_certificate",
            "Certificate is not a currently valid X.509 v3 CA trust anchor meeting profile constraints",
            None,
            Some(request_id),
        )
    })?;
    Ok((label, der, verified))
}

pub(super) async fn insert_pinned_trust_anchor_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    step_up_evidence_id: Uuid,
    req: &CreateLocalAuthTrustAnchorRequest,
) -> Result<(LocalAuthTrustAnchor, i64, String), Response> {
    let (label, der, verified) =
        validate_and_decode_trust_anchor_request(req, ctx.now_epoch_secs, ctx.request_id)?;
    let digest = sha256_hex(&der);
    let subject_hex = encode_digest_hex(&verified.subject_der_sha256);
    let spki_hex = encode_digest_hex(&verified.spki_der_sha256);

    ensure_new_anchor_digest_in_tx(tx, ctx, req.purpose, &digest).await?;

    let row = sqlx::query(
        r#"INSERT INTO aegaeon.environment_local_auth_trust_anchors
             (environment_id, purpose, label, sha256_digest, certificate_der,
              subject_der_sha256, spki_der_sha256, not_before_epoch_secs, not_after_epoch_secs,
              status, created_by_administrator_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'ACTIVE', $10)
           RETURNING id,
             to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at"#,
    )
    .bind(ctx.scope.environment)
    .bind(req.purpose.as_db_str())
    .bind(label)
    .bind(&digest)
    .bind(&der)
    .bind(&subject_hex)
    .bind(&spki_hex)
    .bind(verified.not_before_epoch_secs)
    .bind(verified.not_after_epoch_secs)
    .bind(ctx.administrator_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to insert trust anchor"))?;
    let id: Uuid = row
        .try_get("id")
        .map_err(|_| management_internal_error(ctx.request_id, "Failed to read anchor id"))?;
    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| management_internal_error(ctx.request_id, "Failed to read created_at"))?;

    bump_trust_revision_in_tx(tx, ctx.scope.environment, ctx.request_id).await?;
    let updated_bundle =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    ensure_active_hardware_policy_in_tx(
        tx,
        ctx.scope.environment,
        ctx.now_epoch_secs,
        ctx.request_id,
    )
    .await?;

    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope: ctx.scope,
            administrator_id: ctx.administrator_id,
            request_id: ctx.request_id,
            event_type: "management.localAuthTrustAnchor.created.v1",
            target_type: "LOCAL_AUTH_TRUST_ANCHOR",
            target_id: id.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::TrustAnchorsManage.id(),
                "stepUpEvidenceId": step_up_evidence_id.to_string(),
                "purpose": req.purpose.as_db_str(),
                "sha256Digest": &digest,
                "reason": ctx.reason,
            }),
        },
    )
    .await?;

    Ok((
        LocalAuthTrustAnchor {
            id: id.to_string(),
            environment_id: ctx.scope.environment.to_string(),
            purpose: req.purpose,
            label: label.to_string(),
            sha256_digest: digest,
            subject_der_sha256: subject_hex,
            spki_der_sha256: spki_hex,
            not_before_epoch_secs: verified.not_before_epoch_secs,
            not_after_epoch_secs: verified.not_after_epoch_secs,
            status: "ACTIVE".to_string(),
            created_at,
            retired_at: None,
        },
        updated_bundle.state.revision,
        updated_bundle.trust_fingerprint(),
    ))
}

pub(super) async fn retire_pinned_trust_anchor_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    anchor_id: Uuid,
    retire_dependent_crls: bool,
    step_up_evidence_id: Uuid,
) -> Result<(LocalAuthTrustAnchor, i64, String), Response> {
    let row = sqlx::query(
        r#"UPDATE aegaeon.environment_local_auth_trust_anchors
           SET status = 'RETIRED',
               retired_by_administrator_id = $3,
               retired_at = clock_timestamp()
           WHERE environment_id = $1 AND id = $2 AND status = 'ACTIVE'
           RETURNING id, environment_id, purpose, label, sha256_digest, certificate_der,
                     subject_der_sha256, spki_der_sha256, not_before_epoch_secs, not_after_epoch_secs,
                     status,
                     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at,
                     to_char(retired_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS retired_at"#,
    )
    .bind(ctx.scope.environment)
    .bind(anchor_id)
    .bind(ctx.administrator_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to retire trust anchor"))?
    .ok_or_else(|| {
        error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "Active trust anchor not found in this Environment",
            None,
            Some(ctx.request_id),
        )
    })?;

    let purpose_str: String = row
        .try_get("purpose")
        .map_err(|_| management_internal_error(ctx.request_id, "Invalid purpose"))?;
    let purpose = LocalAuthTrustPurpose::from_db_str(&purpose_str)
        .ok_or_else(|| management_internal_error(ctx.request_id, "Unknown purpose"))?;
    let digest: String = row
        .try_get("sha256_digest")
        .map_err(|_| management_internal_error(ctx.request_id, "Invalid digest"))?;

    let updated_after_retire =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    let retired_der: Vec<u8> = row
        .try_get("certificate_der")
        .map_err(|_| management_internal_error(ctx.request_id, "Invalid retired anchor"))?;
    let superseded = retirement::retire_dependencies(
        tx,
        &ctx,
        &updated_after_retire,
        purpose,
        &retired_der,
        retire_dependent_crls,
    )
    .await?;

    bump_trust_revision_in_tx(tx, ctx.scope.environment, ctx.request_id).await?;
    let final_bundle =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    ensure_active_hardware_policy_in_tx(
        tx,
        ctx.scope.environment,
        ctx.now_epoch_secs,
        ctx.request_id,
    )
    .await?;

    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope: ctx.scope,
            administrator_id: ctx.administrator_id,
            request_id: ctx.request_id,
            event_type: "management.localAuthTrustAnchor.retired.v1",
            target_type: "LOCAL_AUTH_TRUST_ANCHOR",
            target_id: anchor_id.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::TrustAnchorsManage.id(),
                "stepUpEvidenceId": step_up_evidence_id.to_string(),
                "purpose": purpose.as_db_str(),
                "sha256Digest": &digest,
                "retireDependentCrls": retire_dependent_crls,
                "supersededCrlIds": superseded,
                "reason": ctx.reason,
            }),
        },
    )
    .await?;

    let dto = build_retired_anchor_dto(
        &row,
        anchor_id,
        ctx.scope.environment,
        purpose,
        digest,
        ctx.request_id,
    )?;
    Ok((
        dto,
        final_bundle.state.revision,
        final_bundle.trust_fingerprint(),
    ))
}

fn build_retired_anchor_dto(
    row: &sqlx::postgres::PgRow,
    anchor_id: Uuid,
    environment_id: Uuid,
    purpose: LocalAuthTrustPurpose,
    digest: String,
    request_id: &str,
) -> Result<LocalAuthTrustAnchor, Response> {
    Ok(LocalAuthTrustAnchor {
        id: anchor_id.to_string(),
        environment_id: environment_id.to_string(),
        purpose,
        label: row
            .try_get("label")
            .map_err(|_| management_internal_error(request_id, "Invalid anchor label"))?,
        sha256_digest: digest,
        subject_der_sha256: row
            .try_get("subject_der_sha256")
            .map_err(|_| management_internal_error(request_id, "Invalid subject_der_sha256"))?,
        spki_der_sha256: row
            .try_get("spki_der_sha256")
            .map_err(|_| management_internal_error(request_id, "Invalid spki_der_sha256"))?,
        not_before_epoch_secs: row
            .try_get("not_before_epoch_secs")
            .map_err(|_| management_internal_error(request_id, "Invalid not_before_epoch_secs"))?,
        not_after_epoch_secs: row
            .try_get("not_after_epoch_secs")
            .map_err(|_| management_internal_error(request_id, "Invalid not_after_epoch_secs"))?,
        status: "RETIRED".to_string(),
        created_at: row
            .try_get("created_at")
            .map_err(|_| management_internal_error(request_id, "Invalid created_at"))?,
        retired_at: row
            .try_get("retired_at")
            .map_err(|_| management_internal_error(request_id, "Invalid retired_at"))?,
    })
}

struct VerifiedMdsSummary {
    digest: String,
    serial_u64: u64,
    serial_i64: i64,
    next_update: i64,
    model_count_i32: i32,
}

fn verify_uploaded_mds_jws(
    bundle: &EnvironmentTrustBundle,
    jws_trimmed: &str,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<VerifiedMdsSummary, Response> {
    if jws_trimmed.is_empty() || jws_trimmed.len() > 32 * 1024 * 1024 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "compactJws must be non-empty and at most 32 MiB",
            None,
            Some(request_id),
        ));
    }
    let mds_roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    if mds_roots.is_empty() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_mds_trust_anchors",
            "At least one ACTIVE pinned MDS trust anchor is required before uploading an MDS snapshot",
            None,
            Some(request_id),
        ));
    }
    let mds_crls: Vec<&[u8]> = bundle
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|c| c.crl_der.as_slice())
        .collect();
    if mds_crls.is_empty() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_mds_crls",
            "At least one ACTIVE offline MDS CRL is required before verifying an MDS snapshot",
            None,
            Some(request_id),
        ));
    }
    let snapshot = Snapshot::verify(
        jws_trimmed.as_bytes(),
        bundle.state.mds_max_serial,
        now_epoch_secs,
        Trust {
            roots: &mds_roots,
            crls: &mds_crls,
        },
    )
    .ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_or_stale_mds_snapshot",
            "MDS v3.1 compact JWS failed offline verification (invalid signature/chain, revoked signer, stale nextUpdate, or non-increasing serial <= mdsMaxSerial)",
            Some(serde_json::json!({
                "currentMdsMaxSerial": bundle.state.mds_max_serial,
            })),
            Some(request_id),
        )
    })?;

    let digest = encode_digest_hex(&snapshot.digest());
    let serial_u64 = snapshot.serial();
    let serial_i64 = i64::try_from(serial_u64)
        .map_err(|_| management_internal_error(request_id, "MDS serial overflow"))?;
    let next_update = snapshot.next_update_epoch_secs();
    let model_count_i32 = i32::try_from(snapshot.model_count())
        .map_err(|_| management_internal_error(request_id, "MDS model count overflow"))?;
    Ok(VerifiedMdsSummary {
        digest,
        serial_u64,
        serial_i64,
        next_update,
        model_count_i32,
    })
}

pub(super) async fn upload_mds_snapshot_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    bundle: &EnvironmentTrustBundle,
    req: &UploadLocalAuthMdsSnapshotRequest,
) -> Result<(LocalAuthMdsSnapshotStatus, i64, String), Response> {
    let jws_trimmed = req.compact_jws.trim();
    let summary = verify_uploaded_mds_jws(bundle, jws_trimmed, ctx.now_epoch_secs, ctx.request_id)?;

    if req.activate {
        sqlx::query(
            "UPDATE aegaeon.environment_local_auth_mds_snapshots
             SET active = false
             WHERE environment_id = $1 AND active = true",
        )
        .bind(ctx.scope.environment)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            management_database_error(ctx.request_id, &e, "Failed to deactivate prior MDS")
        })?;
    }

    let row = sqlx::query(
        r#"INSERT INTO aegaeon.environment_local_auth_mds_snapshots
             (environment_id, sha256_digest, serial, next_update_epoch_secs, model_count,
              compact_jws, active, staged_by_administrator_id, activated_by_administrator_id,
              activated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                   CASE WHEN $7 THEN $8 ELSE NULL END,
                   CASE WHEN $7 THEN clock_timestamp() ELSE NULL END)
           ON CONFLICT (environment_id, sha256_digest) DO UPDATE
             SET active = CASE WHEN $7 THEN true ELSE aegaeon.environment_local_auth_mds_snapshots.active END,
                 activated_by_administrator_id = CASE WHEN $7 THEN $8 ELSE aegaeon.environment_local_auth_mds_snapshots.activated_by_administrator_id END,
                 activated_at = CASE WHEN $7 THEN clock_timestamp() ELSE aegaeon.environment_local_auth_mds_snapshots.activated_at END
           RETURNING
             to_char(staged_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS staged_at,
             to_char(activated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS activated_at,
             active"#,
    )
    .bind(ctx.scope.environment)
    .bind(&summary.digest)
    .bind(summary.serial_i64)
    .bind(summary.next_update)
    .bind(summary.model_count_i32)
    .bind(jws_trimmed.as_bytes())
    .bind(req.activate)
    .bind(ctx.administrator_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to persist MDS snapshot"))?;

    sqlx::query("UPDATE aegaeon.environment_local_auth_trust_state SET mds_max_serial=GREATEST(mds_max_serial,$2) WHERE environment_id=$1")
        .bind(ctx.scope.environment).bind(summary.serial_i64).execute(&mut **tx).await
        .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to advance staged MDS high water"))?;
    record_mds_trust_state_bump_in_tx(
        tx,
        ctx.scope.environment,
        req.activate
            .then_some((summary.serial_i64, summary.digest.as_str())),
        ctx.request_id,
    )
    .await?;

    let updated =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    validate_mds_transition(tx, ctx, bundle, &updated, req.activate).await?;
    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope: ctx.scope,
            administrator_id: ctx.administrator_id,
            request_id: ctx.request_id,
            event_type: if req.activate {
                "management.localAuthMdsSnapshot.activated.v1"
            } else {
                "management.localAuthMdsSnapshot.staged.v1"
            },
            target_type: "LOCAL_AUTH_MDS_SNAPSHOT",
            target_id: summary.digest.clone(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::MdsRefresh.id(),
                "serial": summary.serial_u64,
                "sha256Digest": &summary.digest,
                "nextUpdateEpochSecs": summary.next_update,
                "activated": req.activate,
                "reason": ctx.reason,
            }),
        },
    )
    .await?;

    let raw_mds = uploaded_mds_row(summary, &row, jws_trimmed, ctx.request_id)?;
    let status = build_mds_status(&raw_mds, &updated, ctx.now_epoch_secs);
    Ok((status, updated.state.revision, updated.trust_fingerprint()))
}

async fn record_mds_trust_state_bump_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    activated_serial_and_digest: Option<(i64, &str)>,
    request_id: &str,
) -> Result<(), Response> {
    if let Some((serial_i64, digest)) = activated_serial_and_digest {
        sqlx::query(
            "UPDATE aegaeon.environment_local_auth_trust_state
             SET revision = revision + 1,
                 mds_max_serial = GREATEST(mds_max_serial, $2),
                 active_mds_digest = $3,
                 active_mds_serial = $2,
                 updated_at = clock_timestamp()
             WHERE environment_id = $1",
        )
        .bind(environment_id)
        .bind(serial_i64)
        .bind(digest)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            management_database_error(request_id, &e, "Failed to update MDS trust state")
        })?;
        Ok(())
    } else {
        bump_trust_revision_in_tx(tx, environment_id, request_id).await
    }
}

async fn load_and_reverify_staged_mds_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    bundle: &EnvironmentTrustBundle,
    digest: &str,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<RawMdsRow, Response> {
    crate::policy::local_authentication::validate_sha256_hex_digest(digest, "digest").map_err(
        |msg| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &msg,
                None,
                Some(request_id),
            )
        },
    )?;
    let row = sqlx::query(
        r#"SELECT sha256_digest, serial, next_update_epoch_secs, model_count, compact_jws, active,
                  to_char(staged_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS staged_at,
                  to_char(activated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS activated_at
           FROM aegaeon.environment_local_auth_mds_snapshots
           WHERE environment_id = $1 AND sha256_digest = $2
           FOR UPDATE"#,
    )
    .bind(environment_id)
    .bind(digest)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to load staged MDS snapshot"))?
    .ok_or_else(|| {
        error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "Staged MDS snapshot not found in this Environment",
            None,
            Some(request_id),
        )
    })?;
    let staged = decode_mds_row(&row, request_id)?;
    let mds_roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    let mds_crls: Vec<&[u8]> = bundle
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|c| c.crl_der.as_slice())
        .collect();
    if mds_roots.is_empty()
        || mds_crls.is_empty()
        || Snapshot::verify(
            &staged.compact_jws,
            bundle.state.active_mds_serial.unwrap_or(0),
            now_epoch_secs,
            Trust {
                roots: &mds_roots,
                crls: &mds_crls,
            },
        )
        .is_none_or(|verified| {
            verified.serial() != staged.serial
                || encode_digest_hex(&verified.digest()) != staged.sha256_digest
                || verified.next_update_epoch_secs() != staged.next_update_epoch_secs
                || verified.model_count() != staged.model_count as usize
        })
    {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_or_stale_mds_snapshot",
            "Staged MDS snapshot failed offline verification at activation time or its serial does not exceed the active serial",
            None,
            Some(request_id),
        ));
    }
    Ok(staged)
}

pub(super) async fn activate_staged_mds_snapshot_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    bundle: &EnvironmentTrustBundle,
    digest: &str,
) -> Result<(LocalAuthMdsSnapshotStatus, i64, String), Response> {
    let staged = load_and_reverify_staged_mds_in_tx(
        tx,
        ctx.scope.environment,
        bundle,
        digest,
        ctx.now_epoch_secs,
        ctx.request_id,
    )
    .await?;

    sqlx::query(
        "UPDATE aegaeon.environment_local_auth_mds_snapshots
         SET active = false
         WHERE environment_id = $1 AND active = true",
    )
    .bind(ctx.scope.environment)
    .execute(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to deactivate prior MDS"))?;

    let act_row = sqlx::query(
        r#"UPDATE aegaeon.environment_local_auth_mds_snapshots
           SET active = true,
               activated_by_administrator_id = $3,
               activated_at = clock_timestamp()
           WHERE environment_id = $1 AND sha256_digest = $2
           RETURNING to_char(activated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS activated_at"#,
    )
    .bind(ctx.scope.environment)
    .bind(digest)
    .bind(ctx.administrator_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to activate staged MDS"))?;
    let serial_i64 = i64::try_from(staged.serial)
        .map_err(|_| management_internal_error(ctx.request_id, "MDS serial overflow"))?;
    record_mds_trust_state_bump_in_tx(
        tx,
        ctx.scope.environment,
        Some((serial_i64, digest)),
        ctx.request_id,
    )
    .await?;

    let updated =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    validate_mds_transition(tx, ctx, bundle, &updated, true).await?;
    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope: ctx.scope,
            administrator_id: ctx.administrator_id,
            request_id: ctx.request_id,
            event_type: "management.localAuthMdsSnapshot.activated.v1",
            target_type: "LOCAL_AUTH_MDS_SNAPSHOT",
            target_id: digest.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::MdsRefresh.id(),
                "serial": staged.serial,
                "sha256Digest": digest,
                "reason": ctx.reason,
            }),
        },
    )
    .await?;

    let mut activated_mds = staged;
    activated_mds.active = true;
    activated_mds.activated_at = act_row
        .try_get("activated_at")
        .map_err(|_| management_internal_error(ctx.request_id, "Invalid activated_at"))?;
    let status = build_mds_status(&activated_mds, &updated, ctx.now_epoch_secs);
    Ok((status, updated.state.revision, updated.trust_fingerprint()))
}

struct AuthenticatedUploadedCrl {
    der: Vec<u8>,
    issuer_chain: Vec<Vec<u8>>,
    info: crate::local_auth_verifier::VerifiedCrlInfo,
}

fn decode_and_authenticate_uploaded_crl(
    bundle: &EnvironmentTrustBundle,
    req: &UploadLocalAuthCrlRequest,
    now_epoch_secs: i64,
    request_id: &str,
) -> Result<AuthenticatedUploadedCrl, Response> {
    let crl_der = STANDARD.decode(req.crl_der_base64.trim()).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "crlDerBase64 must be valid standard Base64",
            None,
            Some(request_id),
        )
    })?;
    if req.issuer_chain_der_base64.len() > 6 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "issuerChainDerBase64 accepts at most 6 intermediate CA certificates",
            None,
            Some(request_id),
        ));
    }
    let mut supplied_chain = Vec::with_capacity(6);
    for encoded in &req.issuer_chain_der_base64 {
        let cert = STANDARD.decode(encoded.trim()).map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "issuerChainDerBase64 entries must be valid standard Base64",
                None,
                Some(request_id),
            )
        })?;
        if cert.is_empty() || cert.len() > 16_384 {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "issuerChainDerBase64 certificates must be 1..=16384 bytes",
                None,
                Some(request_id),
            ));
        }
        supplied_chain.push(cert);
    }

    let extra_trusted_certs =
        extract_verified_mds_authority_certs(bundle, req.purpose, now_epoch_secs);
    let mut trusted_anchors: Vec<&[u8]> = bundle
        .active_anchors_for(req.purpose)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    trusted_anchors.extend(extra_trusted_certs.iter().map(Vec::as_slice));
    if trusted_anchors.is_empty() {
        return Err(error_response(
            StatusCode::CONFLICT,
            "missing_crl_trust_anchors",
            "Cannot verify offline CRL without at least one ACTIVE pinned trust anchor or verified MDS authority certificate",
            None,
            Some(request_id),
        ));
    }
    let supplied_chain_refs: Vec<&[u8]> = supplied_chain.iter().map(Vec::as_slice).collect();
    let candidate = inspect_structural_crl_der(&crl_der, now_epoch_secs).ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_or_expired_crl",
            "Candidate CRL has invalid DER, number or validity window",
            None,
            Some(request_id),
        )
    })?;
    let candidate_issuer = encode_digest_hex(&candidate.issuer_der_sha256);
    let existing_purpose_crls: Vec<&[u8]> = bundle
        .active_crls_for(req.purpose)
        .into_iter()
        // The replaced issuer's old list may be expired. It supplies no parent
        // revocation coverage for its own issuer, and must not prevent renewal.
        .filter(|c| c.issuer_der_sha256 != candidate_issuer)
        .map(|c| c.crl_der.as_slice())
        .collect();

    let verified = inspect_and_authenticate_crl_der(
        &crl_der,
        &trusted_anchors,
        &supplied_chain_refs,
        &existing_purpose_crls,
        now_epoch_secs,
    )
    .ok_or_else(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_or_expired_crl",
            "Offline CRL failed DER v2 completeness, validity window (thisUpdate <= now < nextUpdate), or trusted issuer chain/signature verification",
            None,
            Some(request_id),
        )
    })?;
    Ok(AuthenticatedUploadedCrl {
        der: crl_der,
        issuer_chain: supplied_chain,
        info: verified,
    })
}

fn extract_verified_mds_authority_certs(
    bundle: &EnvironmentTrustBundle,
    purpose: LocalAuthTrustPurpose,
    now_epoch_secs: i64,
) -> Vec<Vec<u8>> {
    if purpose == LocalAuthTrustPurpose::Mds
        || verification::validate_mds_crls(bundle, now_epoch_secs).is_err()
    {
        return Vec::new();
    }
    let Some(mds) = &bundle.active_mds else {
        return Vec::new();
    };
    let roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    let crls: Vec<&[u8]> = bundle
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|c| c.crl_der.as_slice())
        .collect();
    Snapshot::verify(
        &mds.compact_jws,
        mds.serial.saturating_sub(1),
        now_epoch_secs,
        Trust {
            roots: &roots,
            crls: &crls,
        },
    )
    .filter(|snap| {
        snap.serial() == mds.serial
            && encode_digest_hex(&snap.digest()) == mds.sha256_digest
            && snap.next_update_epoch_secs() == mds.next_update_epoch_secs
            && snap.model_count() == mds.model_count as usize
    })
    .map_or_else(Vec::new, |snap| match purpose {
        LocalAuthTrustPurpose::Mds => Vec::new(),
        LocalAuthTrustPurpose::Attestation => snap
            .attestation_roots()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect(),
    })
}

pub(super) async fn upload_offline_crl_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    bundle: &EnvironmentTrustBundle,
    req: &UploadLocalAuthCrlRequest,
) -> Result<(LocalAuthCrlStatus, i64, String), Response> {
    let AuthenticatedUploadedCrl {
        der: crl_der,
        issuer_chain: supplied_chain,
        info: verified,
    } = decode_and_authenticate_uploaded_crl(bundle, req, ctx.now_epoch_secs, ctx.request_id)?;
    let issuer_hash_hex = encode_digest_hex(&verified.issuer_der_sha256);
    let crl_digest = sha256_hex(&crl_der);
    ensure_crl_advance_in_tx(tx, ctx, req.purpose, &issuer_hash_hex, &verified).await?;

    sqlx::query(
        "UPDATE aegaeon.environment_local_auth_crls
         SET active = false, superseded_at = clock_timestamp()
         WHERE environment_id = $1 AND purpose = $2 AND issuer_der_sha256 = $3 AND active = true",
    )
    .bind(ctx.scope.environment)
    .bind(req.purpose.as_db_str())
    .bind(&issuer_hash_hex)
    .execute(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to supersede prior CRL"))?;

    let row = sqlx::query(
        "INSERT INTO aegaeon.environment_local_auth_crls
           (environment_id, purpose, issuer_der_sha256, issuer_display, sha256_digest,
            crl_der, this_update_epoch_secs, next_update_epoch_secs, active,
            uploaded_by_administrator_id, crl_number, issuer_chain_der)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, $10, $11)
         RETURNING id",
    )
    .bind(ctx.scope.environment)
    .bind(req.purpose.as_db_str())
    .bind(&issuer_hash_hex)
    .bind(&verified.issuer_display)
    .bind(&crl_digest)
    .bind(&crl_der)
    .bind(verified.this_update_epoch_secs)
    .bind(verified.next_update_epoch_secs)
    .bind(ctx.administrator_id)
    .bind(verified.crl_number.as_slice())
    .bind(&supplied_chain)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to insert offline CRL"))?;
    let id: Uuid = row
        .try_get("id")
        .map_err(|_| management_internal_error(ctx.request_id, "Failed to read CRL id"))?;

    bump_trust_revision_in_tx(tx, ctx.scope.environment, ctx.request_id).await?;
    let updated =
        load_full_trust_bundle_in_tx(tx, ctx.scope.environment, false, ctx.request_id).await?;
    validate_crl_transition(tx, ctx, bundle, &updated, req.purpose, &issuer_hash_hex).await?;

    write_management_control_plane_audit_event(
        tx,
        ManagementControlPlaneAuditEvent {
            scope: ctx.scope,
            administrator_id: ctx.administrator_id,
            request_id: ctx.request_id,
            event_type: "management.localAuthCrl.refreshed.v1",
            target_type: "LOCAL_AUTH_CRL",
            target_id: id.to_string(),
            data: serde_json::json!({
                "managementActionId": LocalAuthManagementAction::CrlsRefresh.id(),
                "purpose": req.purpose.as_db_str(),
                "issuerDerSha256": &issuer_hash_hex,
                "sha256Digest": &crl_digest,
                "crlNumber": crl_number_decimal(&verified.crl_number),
                "thisUpdateEpochSecs": verified.this_update_epoch_secs,
                "nextUpdateEpochSecs": verified.next_update_epoch_secs,
                "reason": ctx.reason,
            }),
        },
    )
    .await?;

    let seconds_until_expired = verified
        .next_update_epoch_secs
        .saturating_sub(ctx.now_epoch_secs);
    let expired =
        seconds_until_expired <= 0 || ctx.now_epoch_secs < verified.this_update_epoch_secs;
    let status = LocalAuthCrlStatus {
        id: id.to_string(),
        purpose: req.purpose,
        issuer: verified.issuer_display,
        issuer_der_sha256: issuer_hash_hex,
        digest: crl_digest,
        crl_number: crl_number_decimal(&verified.crl_number),
        this_update_epoch_secs: verified.this_update_epoch_secs,
        this_update: format_epoch_rfc3339(verified.this_update_epoch_secs),
        next_update_epoch_secs: verified.next_update_epoch_secs,
        next_update: format_epoch_rfc3339(verified.next_update_epoch_secs),
        seconds_until_expired,
        warning_threshold_reached: expired
            || seconds_until_expired <= CRL_EXPIRY_WARNING_THRESHOLD_SECS,
        expired,
    };
    Ok((status, updated.state.revision, updated.trust_fingerprint()))
}

async fn bump_trust_revision_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: Uuid,
    request_id: &str,
) -> Result<(), Response> {
    sqlx::query(
        "UPDATE aegaeon.environment_local_auth_trust_state
         SET revision = revision + 1, updated_at = clock_timestamp()
         WHERE environment_id = $1",
    )
    .bind(environment_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| management_database_error(request_id, &e, "Failed to bump trust revision"))?;
    Ok(())
}

// An attestation issuer may be rooted exclusively in the signed MDS.
// Restore the MDS signing chain first, then the snapshot, then those
// issuers. The expired rows cannot supply revocation coverage.
async fn validate_mds_transition(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    before: &EnvironmentTrustBundle,
    updated: &EnvironmentTrustBundle,
    activating: bool,
) -> Result<(), Response> {
    let now = ctx.now_epoch_secs;
    let replacing_stale = before
        .active_mds
        .as_ref()
        .is_some_and(|mds| mds.next_update_epoch_secs <= now);
    if activating {
        if let Err(error) = validated_crls(updated, now, ctx.request_id) {
            if !replacing_stale
                || !verification::monitored_crls(updated, now)
                    .iter()
                    .any(|row| {
                        row.purpose == LocalAuthTrustPurpose::Attestation
                            && row.next_update_epoch_secs <= now
                    })
            {
                return Err(error);
            }
            return check_partial_repair(tx, ctx, updated).await;
        }
    } else if replacing_stale {
        // Staging a verified successor advances only the retained serial.
        return check_partial_repair(tx, ctx, updated).await;
    }
    ensure_active_hardware_policy_in_tx(tx, ctx.scope.environment, now, ctx.request_id).await
}

async fn validate_crl_transition(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    bundle: &EnvironmentTrustBundle,
    updated: &EnvironmentTrustBundle,
    purpose: LocalAuthTrustPurpose,
    issuer_hash_hex: &str,
) -> Result<(), Response> {
    // Only the authenticated, monotone replacement of an already expired
    // issuer can make partial progress. Policy activation and serving always
    // require the complete current bundle.
    let now = ctx.now_epoch_secs;
    let renewing_expired = bundle.active_crls.iter().any(|old| {
        old.purpose == purpose
            && old.issuer_der_sha256 == issuer_hash_hex
            && old.next_update_epoch_secs <= now
    });
    let more_expired = updated
        .active_mds
        .as_ref()
        .is_some_and(|m| m.next_update_epoch_secs <= now)
        || verification::monitored_crls(updated, now)
            .iter()
            .any(|row| row.next_update_epoch_secs <= now);
    if renewing_expired && more_expired {
        check_partial_repair(tx, ctx, updated).await?;
    } else {
        ensure_active_hardware_policy_in_tx(tx, ctx.scope.environment, now, ctx.request_id).await?;
    }

    Ok(())
}

// The pending rows keep their high-water marks. They cannot authenticate
// the upload, authorize service, or excuse removal of a configured digest.
async fn check_partial_repair(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    updated: &EnvironmentTrustBundle,
) -> Result<(), Response> {
    let now = ctx.now_epoch_secs;
    let conflict = || {
        error_response(
            StatusCode::CONFLICT,
            "invalid_partial_refresh",
            "Renewal does not preserve the required trust material",
            None,
            Some(ctx.request_id),
        )
    };
    if !verification::valid_partial_repair(updated, now) {
        return Err(conflict());
    }
    let policy = crate::web::management::configuration_version_store::load_environment_policy_document_in_transaction(
        tx, ctx.scope.environment, ctx.request_id).await?;
    if !crate::web::local_auth_trust_runtime::hardware_trust_required(&policy).map_err(|_| {
        management_internal_error(ctx.request_id, "Invalid local authentication policy")
    })? {
        return Ok(());
    }
    let mds = updated.active_mds.as_ref().ok_or_else(conflict)?;
    let hw = &policy
        .local_authentication
        .as_ref()
        .ok_or_else(conflict)?
        .hardware;
    // Once a replacement MDS is live, pinned CRLs must remain reachable.
    let retained = if mds.next_update_epoch_secs > now
        && verification::validate_mds_crls(updated, now).is_ok()
    {
        verification::monitored_crls(updated, now)
    } else {
        updated.active_crls.iter().collect()
    };
    if !retained
        .iter()
        .any(|row| row.purpose == LocalAuthTrustPurpose::Attestation)
    {
        return Err(conflict());
    }
    ensure_candidate_hardware_pins_match(updated, &retained, mds, hw, ctx.request_id)?;
    Ok(())
}

async fn ensure_active_hardware_policy_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment: Uuid,
    now: i64,
    request_id: &str,
) -> Result<(), Response> {
    let policy = crate::web::management::configuration_version_store::load_environment_policy_document_in_transaction(tx, environment, request_id).await?;
    ensure_hardware_policy_trust_ready_in_tx(tx, environment, &policy, now, request_id).await
}

fn crl_number_decimal(number: &[u8; 20]) -> String {
    let mut digits = vec![0u8];
    for byte in number {
        let mut carry = u16::from(*byte);
        for digit in &mut digits {
            let next = u16::from(*digit) * 256 + carry;
            // A decimal remainder is in 0..=9, so narrowing is exact.
            *digit = (next % 10) as u8;
            carry = next / 10;
        }
        while carry != 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

pub(super) async fn load_replica_agreement(
    pool: &PgPool,
    environment_id: Uuid,
    bundle: &EnvironmentTrustBundle,
    expected_replica_ids: &[String],
    material_valid: bool,
    request_id: &str,
) -> Result<(ReplicaDigestAgreementStatus, u64), Response> {
    let trust_fingerprint = bundle.trust_fingerprint();
    let crl_set_digest = bundle.crl_set_digest();
    let obs_rows = sqlx::query(
        "SELECT replica_id, observed_revision, observed_trust_fingerprint, observed_mds_serial, observed_mds_digest,
                observed_crl_set_digest, verified_ok,
                CASE WHEN observed_at > clock_timestamp() THEN -1 ELSE
                    ceil(EXTRACT(EPOCH FROM (clock_timestamp() - observed_at)))::bigint END AS observation_age
         FROM aegaeon.environment_local_auth_replica_observations
         WHERE environment_id = $1 AND replica_id = ANY($2)
           AND COALESCE((SELECT revision FROM aegaeon.environment_local_auth_trust_state
                         WHERE environment_id = $1), 1) = $3",
    )
    .bind(environment_id)
    .bind(expected_replica_ids)
    .bind(bundle.state.revision)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        management_database_error(request_id, &e, "Failed to read replica trust observations")
    })?;
    let observed_replica_count = u32::try_from(obs_rows.len()).unwrap_or(u32::MAX);
    let mut agreeing_replica_count = 0u32;
    let mut agreeing_ids = std::collections::BTreeSet::new();
    let mut remaining = super::replica::LOCAL_AUTH_TRUST_MAX_OBSERVATION_AGE_SECS;
    for row in obs_rows {
        let replica_id: String = row
            .try_get("replica_id")
            .map_err(|_| management_internal_error(request_id, "Invalid replica id"))?;
        let age: i64 = row
            .try_get("observation_age")
            .map_err(|_| management_internal_error(request_id, "Invalid observation age"))?;
        let fp: String = row.try_get("observed_trust_fingerprint").map_err(|_| {
            management_internal_error(request_id, "Invalid observed_trust_fingerprint")
        })?;
        let mds_ser: Option<i64> = row
            .try_get("observed_mds_serial")
            .map_err(|_| management_internal_error(request_id, "Invalid observed_mds_serial"))?;
        let mds_dig: Option<String> = row
            .try_get("observed_mds_digest")
            .map_err(|_| management_internal_error(request_id, "Invalid observed_mds_digest"))?;
        let crl_dig: String = row.try_get("observed_crl_set_digest").map_err(|_| {
            management_internal_error(request_id, "Invalid observed_crl_set_digest")
        })?;
        let ok: bool = row
            .try_get("verified_ok")
            .map_err(|_| management_internal_error(request_id, "Invalid verified_ok"))?;
        let revision: i64 = row
            .try_get("observed_revision")
            .map_err(|_| management_internal_error(request_id, "Invalid observation revision"))?;
        if ok
            && revision == bundle.state.revision
            && material_valid
            && u64::try_from(age)
                .is_ok_and(|age| age < super::replica::LOCAL_AUTH_TRUST_MAX_OBSERVATION_AGE_SECS)
            && fp == trust_fingerprint
            && mds_ser.and_then(|v| u64::try_from(v).ok()) == bundle.state.active_mds_serial
            && mds_dig == bundle.state.active_mds_digest
            && crl_dig == crl_set_digest
        {
            remaining = remaining.min(
                super::replica::LOCAL_AUTH_TRUST_MAX_OBSERVATION_AGE_SECS
                    .saturating_sub(u64::try_from(age).unwrap_or(u64::MAX)),
            );
            agreeing_ids.insert(replica_id);
            agreeing_replica_count = agreeing_replica_count.saturating_add(1);
        }
    }

    Ok((
        ReplicaDigestAgreementStatus {
            expected_trust_fingerprint: trust_fingerprint,
            expected_mds_serial: bundle.state.active_mds_serial,
            expected_mds_digest: bundle.state.active_mds_digest.clone(),
            expected_crl_set_digest: crl_set_digest,
            observed_replica_count,
            agreeing_replica_count,
            all_replicas_agree: !expected_replica_ids.is_empty()
                && observed_replica_count > 0
                && agreeing_replica_count == observed_replica_count
                && expected_replica_ids
                    .iter()
                    .all(|id| agreeing_ids.contains(id)),
        },
        remaining,
    ))
}

async fn ensure_new_anchor_digest_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    purpose: LocalAuthTrustPurpose,
    digest: &str,
) -> Result<(), Response> {
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM aegaeon.environment_local_auth_trust_anchors
            WHERE environment_id = $1 AND purpose = $2 AND sha256_digest = $3
        )",
    )
    .bind(ctx.scope.environment)
    .bind(purpose.as_db_str())
    .bind(digest)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| {
        management_database_error(ctx.request_id, &e, "Failed to check duplicate anchor")
    })?;
    if duplicate {
        return Err(error_response(
            StatusCode::CONFLICT,
            "duplicate_trust_anchor",
            "This trust anchor certificate is already registered for the specified purpose",
            None,
            Some(ctx.request_id),
        ));
    }

    Ok(())
}

async fn ensure_crl_advance_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ctx: TrustMutationContext<'_>,
    purpose: LocalAuthTrustPurpose,
    issuer_hash_hex: &str,
    verified: &crate::local_auth_verifier::VerifiedCrlInfo,
) -> Result<(), Response> {
    let prior = sqlx::query("SELECT crl_number, this_update_epoch_secs FROM aegaeon.environment_local_auth_crl_highwater WHERE environment_id=$1 AND purpose=$2 AND issuer_der_sha256=$3")
        .bind(ctx.scope.environment).bind(purpose.as_db_str()).bind(issuer_hash_hex)
        .fetch_optional(&mut **tx).await
        .map_err(|e| management_database_error(ctx.request_id, &e, "Failed to load CRL high-water mark"))?;
    if let Some(prior) = prior {
        let number: Vec<u8> = prior.try_get("crl_number").map_err(|_| {
            management_internal_error(ctx.request_id, "Invalid CRL high-water number")
        })?;
        let time: i64 = prior.try_get("this_update_epoch_secs").map_err(|_| {
            management_internal_error(ctx.request_id, "Invalid CRL high-water time")
        })?;
        if number.len() != 20
            || verified.crl_number.as_slice() <= number.as_slice()
            || verified.this_update_epoch_secs < time
        {
            return Err(error_response(StatusCode::CONFLICT, "crl_rollback_rejected",
                "CRL number must strictly increase and thisUpdate must not decrease for this issuer and purpose",
                None, Some(ctx.request_id)));
        }
    }

    Ok(())
}

fn uploaded_mds_row(
    summary: VerifiedMdsSummary,
    row: &sqlx::postgres::PgRow,
    jws_trimmed: &str,
    request_id: &str,
) -> Result<RawMdsRow, Response> {
    Ok(RawMdsRow {
        sha256_digest: summary.digest,
        serial: summary.serial_u64,
        next_update_epoch_secs: summary.next_update,
        model_count: u32::try_from(summary.model_count_i32).unwrap_or(0),
        compact_jws: jws_trimmed.as_bytes().to_vec(),
        active: row
            .try_get("active")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS active"))?,
        staged_at: row
            .try_get("staged_at")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS staged_at"))?,
        activated_at: row
            .try_get("activated_at")
            .map_err(|_| management_internal_error(request_id, "Invalid MDS activated_at"))?,
    })
}
