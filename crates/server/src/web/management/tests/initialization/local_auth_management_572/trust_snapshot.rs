//! Persisted issuer chain, authenticated metadata and active-policy pin guards.
use super::crl_monotonicity::{with_fixture, Fixture, TestResult};
use super::*;
use crate::management::types::LocalAuthTrustPurpose;
use crate::web::management::local_auth_trust::store::{
    load_full_trust_bundle_from_pool, validate_environment_trust_bundle, EnvironmentTrustBundle,
    RawCrlRow,
};
use serde_json::{json, Value};
use std::time::Duration;

mod recovery;

const MODEL: &str = "12345678-1234-5678-abcd-123456789abc";

fn agreement(body: &Value, observed: u32, agreeing: u32, all: bool) {
    let status = &body["replicaDigestAgreement"];
    assert_eq!(status["observedReplicaCount"], observed);
    assert_eq!(status["agreeingReplicaCount"], agreeing);
    assert_eq!(status["allReplicasAgree"], all);
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_replica_agreement_requires_complete_fresh_explicit_inventory(
) -> ManagementTestResult {
    with_fixture(async |f| {
        // An explicit two-peer inventory cannot be satisfied by no observation
        // or by one fresh peer, even when all observed material is identical.
        agreement(&f.status().await?.1,0,0,false);
        let expected = ["review-replica-a".to_string(),"review-replica-b".to_string()];
        let a=LocalAuthTrustReplica::new("review-replica-a").with_expected(&expected);
        let b=LocalAuthTrustReplica::new("review-replica-b").with_expected(&expected);
        assert!(matches!(a.sync_environment(&f.pool,f.environment,false,None,f.now).await,
            Err(ReplicaTrustSyncError::AgreementPending)));
        assert!(a.cached_snapshot(f.environment).is_none());
        agreement(&f.status().await?.1,1,1,false);
        b.sync_environment(&f.pool,f.environment,false,None,f.now).await?;
        agreement(&f.status().await?.1,2,2,true);
        let previous=a.sync_verified_inputs(&f.pool,f.environment,None).await?;
        assert!(a.cached_snapshot(f.environment).is_some());
        sqlx::query("UPDATE aegaeon.environment_local_auth_replica_observations SET observed_trust_fingerprint=repeat('0',64) WHERE environment_id=$1 AND replica_id='review-replica-b'")
            .bind(f.environment).execute(&f.admin).await?;
        assert!(matches!(a.sync_verified_inputs(&f.pool,f.environment,None).await,Err(ReplicaTrustSyncError::AgreementPending)));
        assert!(a.cached_snapshot(f.environment).is_none());
        assert!(previous.with_verified_attestation_trust(|_,_|()).is_err());
        sqlx::query("UPDATE aegaeon.environment_local_auth_replica_observations SET observed_revision=observed_revision+1,
            observed_trust_fingerprint=$2 WHERE environment_id=$1 AND replica_id='review-replica-b'")
            .bind(f.environment).bind(bundle(f).await?.trust_fingerprint()).execute(&f.admin).await?;
        assert!(matches!(a.sync_verified_inputs(&f.pool,f.environment,None).await,Err(ReplicaTrustSyncError::AgreementPending)));
        b.sync_environment(&f.pool,f.environment,false,None,f.now).await?;
        let retired=LocalAuthTrustReplica::new("retired-replica");
        retired.sync_environment(&f.pool,f.environment,false,None,f.now).await?;
        sqlx::query("UPDATE aegaeon.environment_local_auth_replica_observations SET verified_ok=false WHERE environment_id=$1 AND replica_id='retired-replica'")
            .bind(f.environment).execute(&f.admin).await?;
        agreement(&f.status().await?.1,2,2,true);
        let no_inventory=crate::web::management::local_auth_trust::store::compute_status_response(
            &f.management,f.environment,true,&[],i64::try_from(crate::web::now_epoch_secs()?)?,
            "missing-inventory-regression").await
            .map_err(|response|format!("status failed: {}",response.status()))?;
        assert!(!no_inventory.replica_digest_agreement.all_replicas_agree);
        let stale=i64::try_from(crate::web::management::local_auth_trust::replica::LOCAL_AUTH_TRUST_MAX_OBSERVATION_AGE_SECS)?+2;
        sqlx::query("UPDATE aegaeon.environment_local_auth_replica_observations SET observed_at=clock_timestamp()-($3::bigint * interval '1 second') WHERE environment_id=$1 AND replica_id=$2")
            .bind(f.environment).bind("review-replica-a").bind(stale).execute(&f.admin).await?;
        agreement(&f.status().await?.1,2,1,false);
        assert!(matches!(b.sync_verified_inputs(&f.pool,f.environment,None).await, Err(ReplicaTrustSyncError::AgreementPending)));
        a.sync_environment(&f.pool,f.environment,false,None,
            i64::try_from(crate::web::now_epoch_secs()?)?).await?;
        agreement(&f.status().await?.1,2,2,true);
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_expired_intermediate_crl_can_refresh_with_current_parent_coverage(
) -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Attestation, &f.pki.att_root_der)
            .await?;
        let parent = f
            .pki
            .sign_crl(false, f.now - 3600, f.now + 86_400, false, false);
        f.accepted(LocalAuthTrustPurpose::Attestation, &parent, &[], 1)
            .await?;
        let (key, cert, name) = intermediate(f);
        let expires = i64::try_from(crate::web::now_epoch_secs()?)? + 8;
        let old = intermediate_crl_with_number(&key, &name, f.now - 3600, expires, 1);
        f.accepted(LocalAuthTrustPurpose::Attestation, &old, &[&cert], 1)
            .await?;
        tokio::time::timeout(Duration::from_secs(15), async {
            while i64::try_from(crate::web::now_epoch_secs()?)? < expires {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await??;
        let now = i64::try_from(crate::web::now_epoch_secs()?)?;
        let loaded = bundle(f).await?;
        assert!(
            validate_environment_trust_bundle(&loaded, now).is_err(),
            "expired old issuer CRL must fence serving"
        );
        let new = intermediate_crl_with_number(&key, &name, now - 1, now + 86_400, 2);
        f.accepted(LocalAuthTrustPurpose::Attestation, &new, &[&cert], 2)
            .await?;
        let refreshed = bundle(f).await?;
        assert!(validate_environment_trust_bundle(&refreshed, now).is_ok());
        assert!(refreshed.active_crls.iter().any(|row| row.crl_der == new));
        assert!(!refreshed.active_crls.iter().any(|row| row.crl_der == old));
        Ok(())
    })
    .await
}

async fn insert_inconsistent_staged(f: &Fixture, which: u8) -> TestResult<String> {
    let payload_serial = 10 + u64::from(which) * 10;
    let jws = f
        .pki
        .sign_mds_jws(payload_serial, &future_utc_date(f.now, 14), MODEL);
    let loaded = bundle(f).await?;
    let roots = [f.pki.mds_root_der.as_slice()];
    let crls: Vec<&[u8]> = loaded
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .iter()
        .map(|row| row.crl_der.as_slice())
        .collect();
    let verified = crate::local_auth_verifier::Snapshot::verify(
        jws.as_bytes(),
        1,
        f.now,
        crate::local_auth_verifier::Trust {
            roots: &roots,
            crls: &crls,
        },
    )
    .ok_or("valid staged signature control")?;
    assert_eq!(verified.serial(), payload_serial);
    let digest = crate::web::management::sha256_hex(jws.as_bytes());
    let serial = i64::try_from(payload_serial)? + i64::from(which == 0);
    let next = verified.next_update_epoch_secs() + i64::from(which == 1);
    let models = i32::try_from(verified.model_count())? + i32::from(which == 2);
    // A restore-like summary/content discrepancy can be inserted without
    // disabling constraints: DER/JWS digest stays correct, but one summary
    // field is inconsistent. It has never been an ACTIVE trust generation.
    sqlx::query(
        "INSERT INTO aegaeon.environment_local_auth_mds_snapshots
        (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,
         active,staged_by_administrator_id) VALUES($1,$2,$3,$4,$5,$6,false,$7)",
    )
    .bind(f.environment)
    .bind(&digest)
    .bind(serial)
    .bind(next)
    .bind(models)
    .bind(jws.as_bytes())
    .bind(f.owner)
    .execute(&f.admin)
    .await?;
    Ok(digest)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_staged_activation_rejects_signed_payload_summary_mismatch() -> ManagementTestResult
{
    with_fixture(async |f| {
        seed_mds(f).await?;
        for which in 0..3 {
            let digest = insert_inconsistent_staged(f, which).await?;
            let before = f.durable_state().await?;
            let (etag, _) = f.status().await?;
            let (status, _, body) = send_json(
                &f.app,
                http_req(
                    Method::POST,
                    &format!("{}/localAuthMdsSnapshots/{digest}/activate", f.base()),
                    Some(json!({"reason":"Reject inconsistent staged metadata"})),
                    Some(&f.cookie),
                    None,
                    Some(&etag),
                    None,
                    true,
                ),
            )
            .await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["errorCode"], "invalid_or_stale_mds_snapshot");
            assert_eq!(f.durable_state().await?, before);
            assert_eq!(bundle(f).await?.state.active_mds_serial, Some(1));
        }
        Ok(())
    })
    .await
}

async fn wait_for_reader_snapshot(admin: &PgPool) -> TestResult {
    tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(
                SELECT 1 FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid
                WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                  AND l.relation='aegaeon.environment_local_auth_trust_anchors'::regclass
                  AND NOT l.granted AND a.query LIKE '%FROM aegaeon.environment_local_auth_trust_anchors%')")
                .fetch_one(admin).await?;
            if blocked { return Ok::<(),sqlx::Error>(()); }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await??;
    Ok(())
}

async fn publish_generation_two(
    f: &Fixture,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> TestResult {
    let jws = f.pki.sign_mds_jws(2, &future_utc_date(f.now, 14), MODEL);
    let digest = crate::web::management::sha256_hex(jws.as_bytes());
    sqlx::query("UPDATE aegaeon.environment_local_auth_mds_snapshots SET active=false WHERE environment_id=$1 AND active")
        .bind(f.environment).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO aegaeon.environment_local_auth_mds_snapshots
        (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,active,
         staged_by_administrator_id,activated_by_administrator_id,activated_at)
        SELECT environment_id,$2,2,next_update_epoch_secs,model_count,$3,true,$4,$4,clock_timestamp()
        FROM aegaeon.environment_local_auth_mds_snapshots WHERE environment_id=$1 AND serial=1")
        .bind(f.environment).bind(&digest).bind(jws.as_bytes()).bind(f.owner).execute(&mut **tx).await?;
    sqlx::query(
        "UPDATE aegaeon.environment_local_auth_trust_state SET revision=revision+1,
        mds_max_serial=2,active_mds_serial=2,active_mds_digest=$2 WHERE environment_id=$1",
    )
    .bind(f.environment)
    .bind(digest)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_repeatable_read_keeps_one_trust_generation_during_activation(
) -> ManagementTestResult {
    with_fixture(async |f| {
        seed_mds(f).await?;
        let mut writer = f.admin.begin().await?;
        // Loader reads trust_state first, then anchors. Block its second read
        // until generation two commits, without changing application code.
        sqlx::query(
            "LOCK TABLE aegaeon.environment_local_auth_trust_anchors IN ACCESS EXCLUSIVE MODE",
        )
        .execute(&mut *writer)
        .await?;
        let pool = f.management.clone();
        let environment = f.environment;
        let reader = tokio::spawn(async move {
            load_full_trust_bundle_from_pool(&pool, environment, "repeatable-read-regression").await
        });
        if let Err(error) = wait_for_reader_snapshot(&f.admin).await {
            writer.rollback().await?;
            let _ = tokio::time::timeout(Duration::from_secs(10), reader).await;
            return Err(error);
        }
        if let Err(error) = publish_generation_two(f, &mut writer).await {
            writer.rollback().await?;
            let _ = tokio::time::timeout(Duration::from_secs(10), reader).await;
            return Err(error);
        }
        writer.commit().await?;
        let old = tokio::time::timeout(Duration::from_secs(10), reader)
            .await??
            .map_err(|response| {
                format!(
                    "consistent old trust snapshot rejected: {}",
                    response.status()
                )
            })?;
        assert_eq!(old.state.active_mds_serial, Some(1));
        assert_eq!(old.active_mds.as_ref().ok_or("old MDS")?.serial, 1);
        assert!(validate_environment_trust_bundle(&old, f.now).is_ok());
        let current = bundle(f).await?;
        assert_eq!(current.state.active_mds_serial, Some(2));
        assert_eq!(current.active_mds.as_ref().ok_or("new MDS")?.serial, 2);
        assert!(validate_environment_trust_bundle(&current, f.now).is_ok());
        Ok(())
    })
    .await
}

async fn bundle(f: &Fixture) -> TestResult<EnvironmentTrustBundle> {
    load_full_trust_bundle_from_pool(&f.management, f.environment, "trust-regression")
        .await
        .map_err(|response| format!("trust bundle rejected with {}", response.status()).into())
}

fn intermediate(f: &Fixture) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    intermediate_for(&f.pki, f.now)
}

fn intermediate_for(pki: &OfflineMdsTestPki, now: i64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let key_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_doc.as_ref(), &rng).unwrap();
    let root = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pki.att_root_pkcs8, &rng)
        .unwrap();
    let name = der_cn_name(&format!("Offline CRL intermediate {}", Uuid::new_v4()));
    let der = OfflineMdsTestPki::sign_cert(
        &root,
        &rng,
        &[3],
        &der_cn_name("Aegaeon Test Hardware Attestation Root CA"),
        &name,
        key.public_key().as_ref(),
        now - 86_400,
        now + 30 * 86_400,
        true,
    );
    (key_doc.as_ref().to_vec(), der, name)
}

fn intermediate_crl(pkcs8: &[u8], name: &[u8], now: i64) -> Vec<u8> {
    intermediate_crl_with_number(pkcs8, name, now - 3600, now + 86_400, 1)
}

fn intermediate_crl_with_number(
    pkcs8: &[u8],
    name: &[u8],
    this_update: i64,
    next_update: i64,
    number: u64,
) -> Vec<u8> {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap();
    let number = der_seq(&[
        vec![6, 3, 0x55, 0x1d, 0x14],
        der_tlv(4, &der_int_positive(&number.to_be_bytes())),
    ]);
    let tbs = der_seq(&[
        vec![2, 1, 1],
        ecdsa_sha256_alg_id(),
        name.to_vec(),
        der_x509_time(this_update),
        der_x509_time(next_update),
        der_tlv(0xa0, &der_seq(&[number])),
    ]);
    let signature = key.sign(&rng, &tbs).unwrap();
    der_seq(&[
        tbs,
        ecdsa_sha256_alg_id(),
        der_bit_string(signature.as_ref(), 0),
    ])
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_crl_chain_survives_reload_and_is_reauthenticated_with_exact_metadata(
) -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Attestation, &f.pki.att_root_der)
            .await?;
        let root_crl = f
            .pki
            .sign_crl(false, f.now - 3600, f.now + 86_400, false, false);
        f.accepted(LocalAuthTrustPurpose::Attestation, &root_crl, &[], 1)
            .await?;
        let (key, cert, name) = intermediate(f);
        let crl = intermediate_crl(&key, &name, f.now);
        f.accepted(LocalAuthTrustPurpose::Attestation, &crl, &[&cert], 1)
            .await?;
        let loaded = bundle(f).await?;
        assert!(validate_environment_trust_bundle(&loaded, f.now).is_ok());
        let index = loaded
            .active_crls
            .iter()
            .position(|row| row.crl_der == crl)
            .ok_or("saved intermediate CRL")?;
        assert_eq!(loaded.active_crls[index].issuer_chain_der, vec![cert]);
        assert_eq!(loaded.active_crls[index].crl_number[19], 1);
        crl_corruptions(&loaded, index, f.now);
        // Without an issuer chain there is no path to the active root. Only
        // its independent direct CRL remains usable, never the unlinked list.
        let mut unlinked = loaded.clone();
        unlinked.active_crls[index].issuer_chain_der.clear();
        let usable = validate_environment_trust_bundle(&unlinked, f.now)?;
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].crl_der, root_crl);
        let mut no_parent = loaded.clone();
        no_parent.active_crls.retain(|row| row.crl_der == crl);
        assert!(validate_environment_trust_bundle(&no_parent, f.now).is_err());
        assert!(validate_environment_trust_bundle(&loaded, f.now + 2 * 86_400).is_err());
        Ok(())
    })
    .await
}

fn crl_corruptions(bundle: &EnvironmentTrustBundle, index: usize, now: i64) {
    let changes: [fn(&mut RawCrlRow); 6] = [
        |row| row.issuer_chain_der[0].clear(),
        |row| row.issuer_der_sha256 = "00".repeat(32),
        |row| row.this_update_epoch_secs -= 1,
        |row| row.next_update_epoch_secs += 1,
        |row| row.crl_number[19] += 1,
        |row| {
            let last = row.crl_der.len() - 1;
            row.crl_der[last] ^= 1;
            row.sha256_digest = crate::web::management::sha256_hex(&row.crl_der);
        },
    ];
    for change in changes {
        let mut corrupted = bundle.clone();
        change(&mut corrupted.active_crls[index]);
        assert!(validate_environment_trust_bundle(&corrupted, now).is_err());
    }
}

async fn upload_mds(f: &Fixture, serial: u64) -> TestResult<(StatusCode, Option<String>, Value)> {
    upload_signed(
        f,
        f.pki
            .sign_mds_jws(serial, &future_utc_date(f.now, 14), MODEL),
    )
    .await
}

async fn upload_signed(
    f: &Fixture,
    signed: String,
) -> TestResult<(StatusCode, Option<String>, Value)> {
    let (etag, _) = f.status().await?;
    Ok(send_json(
        &f.app,
        http_req(
            Method::POST,
            &format!("{}/localAuthMdsSnapshots", f.base()),
            Some(json!({"compactJws":signed,
            "activate":true,"reason":"Activate reviewed offline metadata"})),
            Some(&f.cookie),
            None,
            Some(&etag),
            None,
            true,
        ),
    )
    .await?)
}

async fn seed_mds(f: &Fixture) -> TestResult {
    f.anchor(LocalAuthTrustPurpose::Mds, &f.pki.mds_root_der)
        .await?;
    let crl = f
        .pki
        .sign_crl(true, f.now - 3600, f.now + 30 * 86_400, false, false);
    f.accepted(LocalAuthTrustPurpose::Mds, &crl, &[], 1).await?;
    let (status, _, body) = upload_mds(f, 1).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_metadata_state_row_and_signed_payload_are_checked_as_one_bundle(
) -> ManagementTestResult {
    with_fixture(async |f| {
        seed_mds(f).await?;
        let loaded = bundle(f).await?;
        assert!(validate_environment_trust_bundle(&loaded, f.now).is_ok());
        let changes: [fn(&mut EnvironmentTrustBundle); 7] = [
            |b| b.state.active_mds_serial = Some(2),
            |b| b.state.active_mds_digest = Some("00".repeat(32)),
            |b| b.active_mds = None,
            |b| b.active_mds.as_mut().unwrap().serial = 2,
            |b| b.active_mds.as_mut().unwrap().next_update_epoch_secs += 1,
            |b| b.active_mds.as_mut().unwrap().model_count += 1,
            |b| {
                let m = b.active_mds.as_mut().unwrap();
                m.compact_jws[0] ^= 1;
                m.sha256_digest = crate::web::management::sha256_hex(&m.compact_jws);
                b.state.active_mds_digest = Some(m.sha256_digest.clone());
            },
        ];
        for change in changes {
            let mut bad = loaded.clone();
            change(&mut bad);
            assert!(validate_environment_trust_bundle(&bad, f.now).is_err());
        }
        let mut no_crls = loaded.clone();
        no_crls.active_crls.clear();
        assert!(validate_environment_trust_bundle(&no_crls, f.now).is_err());
        // MDS has expired while its signer certificate and CRL remain current.
        assert!(validate_environment_trust_bundle(&loaded, f.now + 16 * 86_400).is_err());
        Ok(())
    })
    .await
}

async fn pin_hardware(f: &Fixture) -> TestResult<String> {
    seed_mds(f).await?;
    let anchor = f
        .anchor(LocalAuthTrustPurpose::Attestation, &f.pki.att_root_der)
        .await?;
    let crl = f
        .pki
        .sign_crl(false, f.now - 3600, f.now + 86_400, false, false);
    f.accepted(LocalAuthTrustPurpose::Attestation, &crl, &[], 1)
        .await?;
    configure_hardware(f, true).await?;
    Ok(anchor)
}

async fn configure_hardware(f: &Fixture, pin: bool) -> TestResult {
    let loaded = bundle(f).await?;
    let version: Uuid = sqlx::query_scalar(
        "SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=$1",
    )
    .bind(f.environment)
    .fetch_one(&f.management)
    .await?;
    let roots = |purpose| {
        loaded
            .active_anchors_for(purpose)
            .iter()
            .map(|r| r.sha256_digest.clone())
            .collect::<Vec<_>>()
    };
    let (status,_,body)=send_json(&f.app,http_req(Method::PATCH,&format!("{}/policies",f.base()),
        Some(json!({"baseConfigurationVersionId":version,"acrValuesSupported":["urn:test:acr:hardware"],
            "localAuthentication":{"profiles":{"passwordOnly":{"enabled":false},
                "attestedHardwareKey":{"enabled":true,"acr":"urn:test:acr:hardware"}},
                "requirePhishingResistant":true,"hardware":{"allowedAaguids":[MODEL],
                    "mdsTrustAnchorDigests":roots(LocalAuthTrustPurpose::Mds),
                    "attestationTrustAnchorDigests":roots(LocalAuthTrustPurpose::Attestation),
                    "mdsSnapshotDigest":if pin { loaded.state.active_mds_digest.clone() } else { None },"minimumMdsSerial":1,
                    "crlDigests":loaded.active_crls.iter().filter(|_|pin).map(|r|r.sha256_digest.clone()).collect::<Vec<_>>()}}})),
        Some(&f.cookie),None,None,None,true)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_active_hardware_pins_block_incompatible_trust_mutations_atomically(
) -> ManagementTestResult {
    with_fixture(async |f| {
        let att_anchor = pin_hardware(f).await?;
        let before = f.durable_state().await?;
        let newer = f
            .pki
            .sign_crl_with_number(true, f.now - 1800, f.now + 86_400, false, false, 2);
        let (status, _, body) = f.refresh(LocalAuthTrustPurpose::Mds, &newer, &[]).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(f.durable_state().await?, before);
        let (status, _, body) = upload_mds(f, 2).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(f.durable_state().await?, before);
        let (etag, _) = f.status().await?;
        let token = f.token(LocalAuthManagementAction::TrustAnchorsManage)?;
        let (status, _, body) = send_json(
            &f.app,
            http_req(
                Method::POST,
                &format!("{}/localAuthTrustAnchors/{att_anchor}/retire", f.base()),
                Some(json!({"reason":"Test active policy pin protection","retireDependentCrls":true})),
                Some(&f.cookie),
                None,
                Some(&etag),
                Some(&token),
                true,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(f.durable_state().await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_two_expired_intermediate_crls_refresh_sequentially() -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Attestation, &f.pki.att_root_der)
            .await?;
        let parent = f
            .pki
            .sign_crl(false, f.now - 3600, f.now + 86400, false, false);
        f.accepted(LocalAuthTrustPurpose::Attestation, &parent, &[], 1)
            .await?;
        let first = intermediate(f);
        let second = intermediate(f);
        let expires = i64::try_from(crate::web::now_epoch_secs()?)? + 8;
        for (key, cert, name) in [&first, &second] {
            let old = intermediate_crl_with_number(key, name, f.now - 3600, expires, 1);
            f.accepted(LocalAuthTrustPurpose::Attestation, &old, &[cert], 1)
                .await?;
        }
        tokio::time::timeout(Duration::from_secs(15), async {
            while i64::try_from(crate::web::now_epoch_secs()?)? < expires {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await??;
        let now = i64::try_from(crate::web::now_epoch_secs()?)?;
        optional_trust_failure_is_isolated(f).await?;
        let replica = LocalAuthTrustReplica::new("review-replica-a");
        assert!(replica
            .sync_verified_inputs(&f.pool, f.environment, None)
            .await
            .is_err());
        // Even a same-subject CA with a different key has no dependency.
        let other = OfflineMdsTestPki::generate(f.now);
        let unrelated = f
            .anchor(LocalAuthTrustPurpose::Attestation, &other.att_root_der)
            .await?;
        let prior = f.durable_state().await?;
        retire_anchor(f, &unrelated, false).await?;
        assert_eq!(f.durable_state().await?["crls"], prior["crls"]);
        for (index, (key, cert, name)) in [&first, &second].into_iter().enumerate() {
            let new = intermediate_crl_with_number(key, name, now - 1, now + 86400, 2);
            f.accepted(LocalAuthTrustPurpose::Attestation, &new, &[cert], 2)
                .await?;
            assert_eq!(
                validate_environment_trust_bundle(&bundle(f).await?, now).is_ok(),
                index == 1
            );
        }
        let inputs = replica
            .sync_verified_inputs(&f.pool, f.environment, None)
            .await?;
        assert!(inputs
            .with_verified_attestation_trust(|snapshot, trust| snapshot.is_none()
                && trust.roots.contains(&f.pki.att_root_der.as_slice()))
            .unwrap());
        assert!(inputs.with_verified_hardware_trust(|_, _| ()).is_err());
        // Remaining active CRLs may not be orphaned by retiring their root.
        let before_retirement = f.durable_state().await?;
        let loaded = bundle(f).await?;
        let anchor = loaded.active_anchors_for(LocalAuthTrustPurpose::Attestation)[0].id;
        let (etag, _) = f.status().await?;
        let token = f.token(LocalAuthManagementAction::TrustAnchorsManage)?;
        let (status, _, body) = send_json(
            &f.app,
            http_req(
                Method::POST,
                &format!("{}/localAuthTrustAnchors/{anchor}/retire", f.base()),
                Some(json!({"reason":"Retire reviewed anchor"})),
                Some(&f.cookie),
                None,
                Some(&etag),
                Some(&token),
                true,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["errorCode"], "trust_anchor_in_use");
        assert_eq!(f.durable_state().await?, before_retirement);
        retire_anchor(f, &anchor.to_string(), true).await?;
        let after = f.durable_state().await?;
        assert_eq!(after["crlHighWater"], before_retirement["crlHighWater"]);
        assert_eq!(after["crls"].as_array().unwrap().len(), 5);
        assert!(bundle(f).await?.active_crls.is_empty());
        Ok(())
    })
    .await
}

async fn upload_staged(
    f: &Fixture,
    serial: u64,
    activate: bool,
) -> TestResult<(StatusCode, Option<String>, Value)> {
    let (etag, _) = f.status().await?;
    let jws = f
        .pki
        .sign_mds_jws(serial, &future_utc_date(f.now, 14), MODEL);
    let token = f.token(LocalAuthManagementAction::MdsRefresh)?;
    Ok(send_json(
        &f.app,
        http_req(
            Method::POST,
            &format!("{}/localAuthMdsSnapshots", f.base()),
            Some(json!({"compactJws":jws,"activate":activate,"reason":"Stage reviewed metadata"})),
            Some(&f.cookie),
            None,
            Some(&etag),
            Some(&token),
            true,
        ),
    )
    .await?)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_staged_mds_highwater_and_consumer_roots() -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Mds, &f.pki.mds_root_der)
            .await?;
        let parent = f
            .pki
            .sign_crl(true, f.now - 3600, f.now + 86400, false, false);
        f.accepted(LocalAuthTrustPurpose::Mds, &parent, &[], 1)
            .await?;
        let (status, _, body) = upload_staged(f, 15, false).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(bundle(f).await?.state.mds_max_serial, 15);
        assert_eq!(bundle(f).await?.state.active_mds_serial, None);
        for serial in [14, 15] {
            let (status, _, _) = upload_staged(f, serial, false).await?;
            assert!(!status.is_success());
        }
        let digest = body["sha256Digest"]
            .as_str()
            .or_else(|| body["digest"].as_str())
            .ok_or("staged digest")?;
        let (etag, _) = f.status().await?;
        let token = f.token(LocalAuthManagementAction::MdsRefresh)?;
        let (status, _, body) = send_json(
            &f.app,
            http_req(
                Method::POST,
                &format!("{}/localAuthMdsSnapshots/{digest}/activate", f.base()),
                Some(json!({"reason":"Activate reviewed metadata"})),
                Some(&f.cookie),
                None,
                Some(&etag),
                Some(&token),
                true,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(bundle(f).await?.state.active_mds_serial, Some(15));
        // No custom attestation anchor exists: the verified MDS supplies it.
        let att = f
            .pki
            .sign_crl(false, f.now - 3600, f.now + 86400, false, false);
        f.accepted(LocalAuthTrustPurpose::Attestation, &att, &[], 1)
            .await?;
        let replica = LocalAuthTrustReplica::new("review-replica-a");
        let inputs = replica
            .sync_verified_inputs(&f.pool, f.environment, None)
            .await?;
        assert!(inputs
            .with_verified_attestation_trust(|snapshot, trust| snapshot.is_some()
                && trust.roots.contains(&f.pki.att_root_der.as_slice()))
            .unwrap());
        assert_eq!(
            inputs
                .with_verified_hardware_trust(|snapshot, _| snapshot.serial())
                .unwrap(),
            15
        );
        Ok(())
    })
    .await
}

#[test]
fn crl_renewal_uses_only_the_matching_parent_coverage() {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let pki = OfflineMdsTestPki::generate(now);
    let first = intermediate_for(&pki, now);
    let second = intermediate_for(&pki, now);
    let parent = pki.sign_crl(false, now - 3600, now + 86400, false, false);
    let stale1 = intermediate_crl_with_number(&first.0, &first.2, now - 3600, now - 1, 1);
    let stale2 = intermediate_crl_with_number(&second.0, &second.2, now - 3600, now - 1, 1);
    let new1 = intermediate_crl_with_number(&first.0, &first.2, now - 1, now + 86400, 2);
    let new2 = intermediate_crl_with_number(&second.0, &second.2, now - 1, now + 86400, 2);
    use crate::local_auth_verifier::inspect_and_authenticate_crl_der as verify;
    assert!(verify(
        &new1,
        &[&pki.att_root_der],
        &[&first.1],
        &[&parent, &stale2],
        now
    )
    .is_some());
    assert!(verify(
        &new2,
        &[&pki.att_root_der],
        &[&second.1],
        &[&parent, &stale1],
        now
    )
    .is_some());
    assert!(verify(&new1, &[&pki.att_root_der], &[&first.1], &[&stale2], now).is_none());
}

async fn app_for_environment(f: &Fixture) -> TestResult<crate::web::AppState> {
    let (tenant, host): (Uuid, String) =
        sqlx::query_as("SELECT tenant_id,issuer_host FROM aegaeon.environments WHERE id=$1")
            .bind(f.environment)
            .fetch_one(&f.pool)
            .await?;
    let env = crate::web::test_support::TestEnvironment {
        team_id: f.team,
        tenant_id: tenant,
        environment_id: f.environment,
        issuer_url: format!("https://{host}"),
        issuer_host: host,
    };
    let mut state = crate::web::test_support::test_app_state(f.pool.clone(), &env).await?;
    state.management = f.control_plane.clone();
    state.management.database = Some(f.management.clone());
    Ok(state)
}

async fn optional_trust_failure_is_isolated(f: &Fixture) -> TestResult {
    let mut state = app_for_environment(f).await?;
    let result: TestResult = async {
        let mut policy = crate::management::types::PolicyDocument::default();
        state.management.local_auth_runtime_policy = Some(Arc::new(policy.clone()));
        state.management.local_auth_trust_replica =
            Some(Arc::new(LocalAuthTrustReplica::new("optional-trust")));
        state.synchronize_local_auth_trust().await?;
        assert!(!state.runtime_restart.is_requested());
        assert!(state.local_auth_trust_inputs().await.is_err());
        policy.local_authentication = Some(serde_json::from_value(
            json!({"hardware":{"allowedAaguids":[MODEL]}}),
        )?);
        state.management.local_auth_runtime_policy = Some(Arc::new(policy));
        assert!(state.synchronize_local_auth_trust().await.is_err());
        Ok(())
    }
    .await;
    state.db_pool.close().await;
    result
}

async fn retire_anchor(f: &Fixture, id: &str, cascade: bool) -> TestResult {
    expect_retirement(f, id, cascade, StatusCode::OK).await
}

async fn expect_retirement(
    f: &Fixture,
    id: &str,
    cascade: bool,
    expected: StatusCode,
) -> TestResult {
    let (etag, _) = f.status().await?;
    let token = f.token(LocalAuthManagementAction::TrustAnchorsManage)?;
    let (status, _, body) = send_json(
        &f.app,
        http_req(
            Method::POST,
            &format!("{}/localAuthTrustAnchors/{id}/retire", f.base()),
            Some(json!({"reason":"Emergency retirement","retireDependentCrls":cascade})),
            Some(&f.cookie),
            None,
            Some(&etag),
            Some(&token),
            true,
        ),
    )
    .await?;
    assert_eq!(status, expected, "{body}");
    if expected == StatusCode::CONFLICT {
        assert_eq!(body["errorCode"], "trust_anchor_in_use");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_expired_root_emergency_retirement_preserves_issuer_floors() -> ManagementTestResult
{
    with_fixture(async |f| {
        let purpose = LocalAuthTrustPurpose::Attestation;
        let rng = SystemRandom::new();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &f.pki.att_root_pkcs8, &rng)
                .unwrap();
        let name = der_cn_name("Aegaeon Test Hardware Attestation Root CA");
        let expires = i64::try_from(crate::web::now_epoch_secs()?)? + 10;
        let cert = OfflineMdsTestPki::sign_cert(
            &key,
            &rng,
            &[7],
            &name,
            &name,
            key.public_key().as_ref(),
            f.now - 86400,
            expires,
            true,
        );
        let id = f.anchor(purpose, &cert).await?;
        let list = f
            .pki
            .sign_crl_with_number(false, f.now - 300, f.now + 86400, false, false, 7);
        f.accepted(purpose, &list, &[], 7).await?;
        let before = f.durable_state().await?;
        tokio::time::timeout(Duration::from_secs(16), async {
            while i64::try_from(crate::web::now_epoch_secs()?)? <= expires {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            TestResult::Ok(())
        })
        .await??;
        let now = i64::try_from(crate::web::now_epoch_secs()?)?;
        assert!(validate_environment_trust_bundle(&bundle(f).await?, now).is_err());
        retire_anchor(f, &id, true).await?;
        assert!(bundle(f).await?.active_crls.is_empty());
        assert_eq!(
            f.durable_state().await?["crlHighWater"],
            before["crlHighWater"]
        );
        let next = OfflineMdsTestPki::generate(now);
        f.anchor(purpose, &next.att_root_der).await?;
        for (number, timestamp) in [(7, f.now - 2), (8, f.now - 301)] {
            let stale =
                next.sign_crl_with_number(false, timestamp, now + 86400, false, false, number);
            let (status, _, body) = f.refresh(purpose, &stale, &[]).await?;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["errorCode"], "crl_rollback_rejected");
        }
        let fresh = next.sign_crl_with_number(false, now - 1, now + 86400, false, false, 8);
        f.accepted(purpose, &fresh, &[], 8).await?;
        validate_environment_trust_bundle(&bundle(f).await?, now)?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_mds_retirement_cascades_only_without_dependent_snapshot() -> ManagementTestResult {
    with_fixture(async |f| {
        let purpose = LocalAuthTrustPurpose::Mds;
        let id = f.anchor(purpose, &f.pki.mds_root_der).await?;
        let list = f
            .pki
            .sign_crl(true, f.now - 60, f.now + 86400, false, false);
        f.accepted(purpose, &list, &[], 1).await?;
        let before = f.durable_state().await?;
        expect_retirement(f, &id, false, StatusCode::CONFLICT).await?;
        retire_anchor(f, &id, true).await?;
        assert!(bundle(f).await?.active_crls.is_empty());
        assert_eq!(
            before["crlHighWater"],
            f.durable_state().await?["crlHighWater"]
        );
        Ok(())
    })
    .await?;
    with_fixture(async |f| {
        let purpose = LocalAuthTrustPurpose::Mds;
        let id = f.anchor(purpose, &f.pki.mds_root_der).await?;
        let list = f
            .pki
            .sign_crl(true, f.now - 60, f.now + 86400, false, false);
        f.accepted(purpose, &list, &[], 1).await?;
        for (serial, activate) in [(1, false), (2, true)] {
            let (status, _, body) = upload_staged(f, serial, activate).await?;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let before = f.durable_state().await?;
            expect_retirement(f, &id, true, StatusCode::CONFLICT).await?;
            assert_eq!(before, f.durable_state().await?);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_effective_status_only_isolates_exclusively_blocked_issuers() -> ManagementTestResult
{
    with_fixture(async |f| {
        seed_mds(f).await?;
        let effective = future_utc_date(f.now, 2);
        let boundary = (f.now.div_euclid(86400) + 2) * 86400;
        let signed = f
            .pki
            .sign_mds_entries(2, &future_utc_date(f.now, 14), MODEL, |entries| {
                let other = Uuid::new_v4();
                let mut healthy = entries[0].clone();
                healthy["aaguid"] = json!(other);
                healthy["metadataStatement"]["aaguid"] = json!(other);
                healthy["metadataStatement"]["authenticatorGetInfo"]["aaguid"] =
                    json!(other.simple().to_string());
                healthy["metadataStatement"]["attestationRootCertificates"] =
                    json!([STANDARD.encode(&f.pki.mds_root_der)]);
                entries[0]["statusReports"] =
                    json!([{"status":"FIDO_CERTIFIED_L2","effectiveDate":"2025-01-01"},{"status":"REVOKED","effectiveDate":effective}]);
                entries.as_array_mut().unwrap().push(healthy);
            });
        let (status, _, body) = upload_signed(f, signed).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let purpose = LocalAuthTrustPurpose::Attestation;
        let list = f
            .pki
            .sign_crl(false, f.now - 60, boundary + 3600, false, false);
        let healthy = f
            .pki
            .sign_crl(true, f.now - 60, boundary + 86400, false, false);
        f.accepted(purpose, &list, &[], 1).await?;
        f.accepted(purpose, &healthy, &[], 1).await?;
        let loaded = bundle(f).await?;
        let before = validate_environment_trust_bundle(&loaded, boundary - 1)?;
        assert_eq!(before.len(), 3);
        for now in [boundary, boundary + 7200] {
            let after = validate_environment_trust_bundle(&loaded, now)?;
            assert_eq!(after.len(), 2);
            assert!(after
                .iter()
                .any(|c| c.purpose == purpose && c.crl_der == healthy));
            assert!(!after.iter().any(|c| c.crl_der == list));
        }
        assert!(validate_environment_trust_bundle(&loaded, boundary + 86401).is_err());
        let mut tampered = loaded.clone();
        tampered
            .active_crls
            .iter_mut()
            .find(|c| c.crl_der == list)
            .unwrap()
            .sha256_digest
            .clear();
        assert!(validate_environment_trust_bundle(&tampered, boundary).is_err());
        f.anchor(purpose, &f.pki.att_root_der).await?;
        let pinned = bundle(f).await?;
        assert_eq!(
            validate_environment_trust_bundle(&pinned, boundary)?.len(),
            3
        );
        assert!(validate_environment_trust_bundle(&pinned, boundary + 7200).is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_vendor_root_replacement_preserves_independent_attestation() -> ManagementTestResult
{
    with_fixture(async |f| {
        seed_mds(f).await?;
        let purpose = LocalAuthTrustPurpose::Attestation;
        let old = f
            .pki
            .sign_crl(false, f.now - 60, f.now + 3600, false, false);
        f.accepted(purpose, &old, &[], 1).await?;
        f.anchor(purpose, &f.pki.mds_root_der).await?;
        let current = f
            .pki
            .sign_crl(true, f.now - 60, f.now + 86400, false, false);
        f.accepted(purpose, &current, &[], 1).await?;
        let before = bundle(f).await?;
        assert_eq!(validate_environment_trust_bundle(&before, f.now)?.len(), 3);
        let signed = f
            .pki
            .sign_mds_entries(2, &future_utc_date(f.now, 14), MODEL, |entries| {
                entries[0]["metadataStatement"]["attestationRootCertificates"] =
                    json!([STANDARD.encode(&f.pki.mds_root_der)]);
            });
        let (status, _, body) = upload_signed(f, signed).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let loaded = bundle(f).await?;
        assert_eq!(loaded.state.active_mds_serial, Some(2));
        assert_eq!(loaded.active_crls_for(purpose).len(), 2);
        let usable = validate_environment_trust_bundle(&loaded, f.now + 3601)?;
        assert_eq!(usable.len(), 2);
        assert!(!usable.iter().any(|c| c.crl_der == old));
        let status = crate::web::management::local_auth_trust::store::compute_status_response(
            &f.management,
            f.environment,
            true,
            &[],
            f.now + 3601,
            "excluded-crl-metrics",
        )
        .await
        .map_err(|r| format!("status {}", r.status()))?;
        assert!(status.active_crls.iter().any(|r| r.expired));
        recovery::assert_gauge(f.environment, "aegaeon_webauthn_crl_expired", |v| {
            v.abs() < f64::EPSILON
        });
        recovery::assert_gauge(
            f.environment,
            "aegaeon_webauthn_crl_min_seconds_until_expired",
            |v| v > 0.0,
        );
        let inputs = LocalAuthTrustReplica::new("review-replica-a")
            .sync_verified_inputs(&f.pool, f.environment, None)
            .await?;
        assert!(inputs
            .with_verified_attestation_trust(|_, trust| {
                crate::local_auth_verifier::assert_ordinary_passkey_vectors(trust);
                trust.roots.contains(&f.pki.mds_root_der.as_slice())
                    && !trust.roots.contains(&f.pki.att_root_der.as_slice())
                    && trust.crls.contains(&current.as_slice())
                    && !trust.crls.contains(&old.as_slice())
            })
            .unwrap());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_mds_activation_rolls_back_invalid_optional_bundle() -> ManagementTestResult {
    with_fixture(async |f| {
        seed_mds(f).await?;
        let (status, _, staged) = upload_staged(f, 2, false).await?;
        assert_eq!(status, StatusCode::CREATED, "{staged}");
        let digest = staged["sha256Digest"].as_str().or_else(|| staged["digest"].as_str()).ok_or("digest")?;
        // Insert a structurally valid but mislabeled list, without mutating
        // immutable history or disabling the high-water trigger.
        sqlx::query("INSERT INTO aegaeon.environment_local_auth_crls
            (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,
             crl_der,crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs)
            SELECT environment_id,'attestation',issuer_der_sha256,'wrong',sha256_digest,
             crl_der,crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs
            FROM aegaeon.environment_local_auth_crls WHERE environment_id=$1 AND purpose='mds' AND active")
            .bind(f.environment).execute(&f.admin).await?;
        let before = bundle(f).await?;
        let (status, _, body) = upload_mds(f, 3).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.to_string().contains("invalid_offline_trust_bundle"));
        let (etag, _) = f.status().await?;
        let token = f.token(LocalAuthManagementAction::MdsRefresh)?;
        let (status, _, body) = send_json(&f.app, http_req(
            Method::POST,
            &format!("{}/localAuthMdsSnapshots/{digest}/activate", f.base()),
            Some(json!({"reason":"Activate reviewed metadata"})),
            Some(&f.cookie), None, Some(&etag), Some(&token), true,
        )).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.to_string().contains("invalid_offline_trust_bundle"));
        let after = bundle(f).await?;
        assert_eq!(after.state.revision, before.state.revision);
        assert_eq!(after.state.active_mds_serial, Some(1));
        assert_eq!(after.state.mds_max_serial, 2);
        Ok(())
    }).await
}
