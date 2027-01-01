//! End-to-end PostgreSQL 18 integration tests for Issue `#572`:
//! 1. `configurationDocument.policy.localAuthentication` validation, persistence,
//!    activation, runtime reload, backward compatibility, `rp_ids_overlap`, and
//!    the environment-agnostic `#315` recovery-availability gate (`acknowledgeNoRecoveryPath`).
//! 2. Asymmetric `#315` management step-up enforcement vs `#317` `localAuthTrustRefresh`
//!    service-principal automation.
//! 3. `/api/v1` offline FIDO MDS v3.1, pinned trust-anchor, and offline DER v2 CRL
//!    management, strictly increasing serials, multi-replica digest agreement,
//!    restart/restore fail-closed verification, and Prometheus observability.
//! 4. `/api/v1` end-user factor metadata inspection (under least-privilege management
//!    role with zero secret access), two-axis revocation preserving
//!    `end_user_totp_replay_state`, and exact-`request_id` `#315`-gated recovery permits.

use super::*;
use crate::local_credentials::factors::{
    AccountFactors, FactorKind, Quota, SeedAlgorithm, WrappingKey, WrappingKeys,
};
use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::web::management::local_auth_trust::replica::{
    LocalAuthTrustReplica, ReplicaTrustSyncError,
};
use crate::web::management::step_up::{
    RegistryManagementStepUpProvider, MANAGEMENT_STEP_UP_HEADER,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use std::num::NonZeroU32;
use std::sync::Arc;
use time::OffsetDateTime;

mod atomic_mutations;
mod crl_monotonicity;
mod trust_snapshot;

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let mut stripped = bytes;
    while stripped.len() > 1 && stripped[0] == 0 {
        stripped = &stripped[1..];
    }
    let mut val = Vec::with_capacity(stripped.len() + 1);
    if stripped[0] & 0x80 != 0 {
        val.push(0);
    }
    val.extend_from_slice(stripped);
    der_tlv(0x02, &val)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_x509_time(epoch_secs: i64) -> Vec<u8> {
    let dt = OffsetDateTime::from_unix_timestamp(epoch_secs).expect("valid epoch");
    if (1950..=2049).contains(&dt.year()) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year().rem_euclid(100),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, text.as_bytes())
    } else {
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, text.as_bytes())
    }
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x04, 0x03],
        der_tlv(0x0c, cn.as_bytes()),
    ]);
    let rdn = der_tlv(0x31, &attr);
    der_seq(&[rdn])
}

fn p256_spki(uncompressed_pub: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[
        vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ]);
    der_seq(&[alg, der_bit_string(uncompressed_pub, 0)])
}

fn ecdsa_sha256_alg_id() -> Vec<u8> {
    der_seq(&[vec![
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ]])
}

struct OfflineMdsTestPki {
    mds_root_pkcs8: Vec<u8>,
    mds_root_der: Vec<u8>,
    mds_leaf_pkcs8: Vec<u8>,
    mds_leaf_der: Vec<u8>,
    mds_leaf_serial: [u8; 4],
    att_root_pkcs8: Vec<u8>,
    att_root_der: Vec<u8>,
}

impl OfflineMdsTestPki {
    fn generate(now: i64) -> Self {
        let rng = SystemRandom::new();
        let mds_root_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("pkcs8");
        let mds_root_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, mds_root_doc.as_ref(), &rng)
                .expect("kp");
        let mds_root_name = der_cn_name("Aegaeon Test FIDO MDS Root CA");
        let mds_root_der = Self::sign_cert(
            &mds_root_kp,
            &rng,
            &[0x01],
            &mds_root_name,
            &mds_root_name,
            mds_root_kp.public_key().as_ref(),
            now - 86_400,
            now + 365 * 86_400,
            true,
        );

        let mds_leaf_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("pkcs8");
        let mds_leaf_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, mds_leaf_doc.as_ref(), &rng)
                .expect("kp");
        let mds_leaf_serial = [0x10, 0x20, 0x30, 0x40];
        let mds_leaf_name = der_cn_name("Aegaeon Test FIDO MDS Signer");
        let mds_leaf_der = Self::sign_cert(
            &mds_root_kp,
            &rng,
            &mds_leaf_serial,
            &mds_root_name,
            &mds_leaf_name,
            mds_leaf_kp.public_key().as_ref(),
            now - 86_400,
            now + 90 * 86_400,
            false,
        );

        let att_root_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("pkcs8");
        let att_root_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, att_root_doc.as_ref(), &rng)
                .expect("kp");
        let att_root_name = der_cn_name("Aegaeon Test Hardware Attestation Root CA");
        let att_root_der = Self::sign_cert(
            &att_root_kp,
            &rng,
            &[0x02],
            &att_root_name,
            &att_root_name,
            att_root_kp.public_key().as_ref(),
            now - 86_400,
            now + 365 * 86_400,
            true,
        );

        Self {
            mds_root_pkcs8: mds_root_doc.as_ref().to_vec(),
            mds_root_der,
            mds_leaf_pkcs8: mds_leaf_doc.as_ref().to_vec(),
            mds_leaf_der,
            mds_leaf_serial,
            att_root_pkcs8: att_root_doc.as_ref().to_vec(),
            att_root_der,
        }
    }

    #[expect(clippy::too_many_arguments, reason = "test X.509 builder")]
    fn sign_cert(
        issuer_kp: &EcdsaKeyPair,
        rng: &SystemRandom,
        serial: &[u8],
        issuer_name: &[u8],
        subject_name: &[u8],
        subject_pub: &[u8],
        not_before: i64,
        not_after: i64,
        is_ca: bool,
    ) -> Vec<u8> {
        let version = der_tlv(0xa0, &[0x02, 0x01, 0x02]);
        let validity = der_seq(&[der_x509_time(not_before), der_x509_time(not_after)]);
        let bc_ext = if is_ca {
            der_seq(&[
                vec![0x06, 0x03, 0x55, 0x1d, 0x13],
                vec![0x01, 0x01, 0xff],
                der_tlv(0x04, &der_seq(&[vec![0x01, 0x01, 0xff]])),
            ])
        } else {
            der_seq(&[
                vec![0x06, 0x03, 0x55, 0x1d, 0x13],
                vec![0x01, 0x01, 0xff],
                der_tlv(0x04, &der_seq(&[])),
            ])
        };
        let ku_bits = if is_ca {
            der_bit_string(&[0x06], 1)
        } else {
            der_bit_string(&[0x80], 7)
        };
        let ku_ext = der_seq(&[
            vec![0x06, 0x03, 0x55, 0x1d, 0x0f],
            vec![0x01, 0x01, 0xff],
            der_tlv(0x04, &ku_bits),
        ]);
        let exts = der_tlv(0xa3, &der_seq(&[bc_ext, ku_ext]));
        let tbs = der_seq(&[
            version,
            der_int_positive(serial),
            ecdsa_sha256_alg_id(),
            issuer_name.to_vec(),
            validity,
            subject_name.to_vec(),
            p256_spki(subject_pub),
            exts,
        ]);
        let sig = issuer_kp.sign(rng, &tbs).expect("sign cert");
        der_seq(&[tbs, ecdsa_sha256_alg_id(), der_bit_string(sig.as_ref(), 0)])
    }

    fn sign_crl(
        &self,
        for_mds: bool,
        this_update: i64,
        next_update: i64,
        revoke_mds_leaf: bool,
        include_idp_partial_ext: bool,
    ) -> Vec<u8> {
        self.sign_crl_with_number(
            for_mds,
            this_update,
            next_update,
            revoke_mds_leaf,
            include_idp_partial_ext,
            1,
        )
    }

    fn sign_crl_with_number(
        &self,
        for_mds: bool,
        this_update: i64,
        next_update: i64,
        revoke_mds_leaf: bool,
        include_idp_partial_ext: bool,
        number: u64,
    ) -> Vec<u8> {
        let rng = SystemRandom::new();
        let (pkcs8, issuer_name) = if for_mds {
            (
                &self.mds_root_pkcs8,
                der_cn_name("Aegaeon Test FIDO MDS Root CA"),
            )
        } else {
            (
                &self.att_root_pkcs8,
                der_cn_name("Aegaeon Test Hardware Attestation Root CA"),
            )
        };
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).expect("kp");
        let mut items = vec![
            vec![0x02, 0x01, 0x01],
            ecdsa_sha256_alg_id(),
            issuer_name,
            der_x509_time(this_update),
            der_x509_time(next_update),
        ];
        if revoke_mds_leaf {
            let entry = der_seq(&[
                der_int_positive(&self.mds_leaf_serial),
                der_x509_time(this_update),
            ]);
            items.push(der_seq(&[entry]));
        }
        let crl_number_ext = der_seq(&[
            vec![0x06, 0x03, 0x55, 0x1d, 0x14],
            der_tlv(0x04, &der_int_positive(&number.to_be_bytes())),
        ]);
        let mut crl_exts = vec![crl_number_ext];
        if include_idp_partial_ext {
            // OID 2.5.29.28 (issuingDistributionPoint) critical
            let idp_ext = der_seq(&[
                vec![0x06, 0x03, 0x55, 0x1d, 0x1c],
                vec![0x01, 0x01, 0xff],
                der_tlv(0x04, &der_seq(&[vec![0x81, 0x01, 0xff]])),
            ]);
            crl_exts.push(idp_ext);
        }
        items.push(der_tlv(0xa0, &der_seq(&crl_exts)));
        let tbs = der_seq(&items);
        let sig = kp.sign(&rng, &tbs).expect("sign crl");
        der_seq(&[tbs, ecdsa_sha256_alg_id(), der_bit_string(sig.as_ref(), 0)])
    }

    fn sign_mds_jws(&self, serial: u64, next_update_date: &str, aaguid_str: &str) -> String {
        self.sign_mds_entries(serial, next_update_date, aaguid_str, |_| {})
    }

    fn sign_mds_entries(
        &self,
        serial: u64,
        next_update_date: &str,
        aaguid_str: &str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> String {
        let rng = SystemRandom::new();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.mds_leaf_pkcs8, &rng)
                .expect("fixed kp");
        let header = serde_json::json!({
            "alg": "ES256",
            "x5c": [STANDARD.encode(&self.mds_leaf_der)],
        });
        let simple_aaguid = Uuid::parse_str(aaguid_str)
            .expect("valid test aaguid")
            .simple()
            .to_string();
        let mut payload = serde_json::json!({
            "legalHeader": "FIDO Metadata Service Test Legal Header",
            "no": serial,
            "nextUpdate": next_update_date,
            "entries": [
                {
                    "aaguid": aaguid_str,
                    "metadataStatement": {
                        "aaguid": aaguid_str,
                        "attestationTypes": ["basic_full"],
                        "attestationRootCertificates": [STANDARD.encode(&self.att_root_der)],
                        "keyProtection": ["hardware", "secure_element"],
                        "authenticatorGetInfo": {
                            "aaguid": simple_aaguid,
                            "versions": ["FIDO_2_0", "FIDO_2_1"]
                        }
                    },
                    "statusReports": [
                        {
                            "status": "FIDO_CERTIFIED_L2",
                            "effectiveDate": "2025-01-01"
                        }
                    ]
                }
            ]
        });
        edit(&mut payload["entries"]);
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = kp.sign(&rng, signing_input.as_bytes()).expect("sign jws");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

fn future_utc_date(now_epoch_secs: i64, days_ahead: i64) -> String {
    let dt = OffsetDateTime::from_unix_timestamp(now_epoch_secs + days_ahead * 86_400)
        .expect("future date");
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

fn session_id_from_cookie(cookie: &str) -> &str {
    cookie
        .strip_prefix("aegaeon_admin_session=")
        .expect("session prefix")
}

#[expect(
    clippy::too_many_arguments,
    reason = "flexible HTTP request builder for management tests"
)]
fn http_req(
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
    session_cookie: Option<&str>,
    bearer_token: Option<&str>,
    if_match: Option<&str>,
    step_up_token: Option<&str>,
    include_csrf: bool,
) -> Request<Body> {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(cookie) = session_cookie {
        builder = builder.header("cookie", format!("csrf_token=csrf-test; {cookie}"));
        if include_csrf
            && matches!(
                method,
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            )
        {
            builder = builder
                .header("origin", "https://admin.aegaeon.test")
                .header("x-csrf-token", "csrf-test");
        }
    }
    if let Some(token) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(etag) = if_match {
        builder = builder.header("if-match", etag);
    }
    if let Some(step_up) = step_up_token {
        builder = builder.header(MANAGEMENT_STEP_UP_HEADER, step_up);
    }
    let body_bytes = if let Some(json) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(json.to_string())
    } else {
        Body::empty()
    };
    builder
        .extension(ConnectInfo(
            "127.0.0.1:43210".parse::<std::net::SocketAddr>().unwrap(),
        ))
        .body(body_bytes)
        .unwrap()
}

async fn send_json(
    app: &axum::Router,
    req: Request<Body>,
) -> anyhow::Result<(StatusCode, Option<String>, serde_json::Value)> {
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = body::to_bytes(resp.into_body(), 2 * 1024 * 1024).await?;
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }))
    };
    Ok((status, etag, json))
}

#[tokio::test]
#[ignore = "requires PostgreSQL with CREATEDB; uses an isolated disposable database"]
async fn pg_572_local_auth_configuration_asymmetric_step_up_mds_crls_and_recovery_permits(
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result: ManagementTestResult = async {
        let initialized = initialize_management(&pool, &input()).await?;
        let management_pool = crate::web::test_support::test_management_pool(&pool).await?;
        let team_id = initialized.team_id;
        let env_id = initialized.environment_id;
        let base_prefix = format!("/api/v1/teams/{team_id}/environments/{env_id}");
        let policy_uri = format!("{base_prefix}/policies");

        let owner_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM aegaeon.administrators WHERE email = $1",
        )
        .bind(&input().owner_email)
        .fetch_one(&pool)
        .await?;

        // ------------------------------------------------------------------
        // Phase 1: #315 INACTIVE (default DisabledManagementStepUpProvider)
        // ------------------------------------------------------------------
        let mut mgmt_no_315 = test_management_state();
        mgmt_no_315.cfg = Arc::new(
            super::super::super::ManagementConfig::try_from_env_with_database(&management_pool).await?,
        );
        Arc::make_mut(&mut mgmt_no_315.cfg).local_auth_expected_replica_ids =
            vec!["replica-01a".into(), "replica-02c".into()];
        let (app_no_315, cookie_no_315) =
            login_with_management_state(&management_pool, mgmt_no_315.clone()).await?;

        // Backward compatibility: omitted localAuthentication keeps legacy_password_only
        let initial_rt = crate::runtime_configuration::load_database_runtime_configuration(
            &pool,
            &initialized.issuer_host,
        )
        .await?;
        assert!(initial_rt.state.policy.local_authentication.is_none());
        assert!(
            initial_rt
                .state
                .policy
                .effective_local_auth_policy()
                .is_legacy_password_only_mode()
        );

        // RP overlap check: overlapping management RP ID fails closed
        let mgmt_overlap = mgmt_no_315
            .clone()
            .with_management_rp_id(Some("aegaeon.test".to_string()));
        let (app_overlap, cookie_overlap) =
            login_with_management_state(&management_pool, mgmt_overlap).await?;
        let (st_overlap, _, body_overlap) = send_json(
            &app_overlap,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": initial_rt.active_configuration_version_id,
                    "acrValuesSupported": ["urn:aegaeon:acr:pwd"],
                    "localPasswordAcr": "urn:aegaeon:acr:pwd",
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" }
                        }
                    }
                })),
                Some(&cookie_overlap),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_overlap, StatusCode::BAD_REQUEST, "{body_overlap}");
        assert_eq!(body_overlap["errorCode"], "rp_boundary_conflict");

        // Invalid pubKeyCredParams (-257) rejected fail-closed
        let (st_bad_alg, _, _) = send_json(
            &app_no_315,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": initial_rt.active_configuration_version_id,
                    "acrValuesSupported": ["urn:aegaeon:acr:pwd"],
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" }
                        },
                        "pubKeyCredParams": [-7, -257]
                    }
                })),
                Some(&cookie_no_315),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_bad_alg, StatusCode::BAD_REQUEST);

        // Unconfirmed RC-8 provider contract rejects totp.allowSha1Compatibility
        let (st_rc8, _, body_rc8) = send_json(
            &app_no_315,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": initial_rt.active_configuration_version_id,
                    "acrValuesSupported": ["urn:aegaeon:acr:pwd", "urn:aegaeon:acr:totp"],
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" }
                        },
                        "totp": { "allowSha1Compatibility": true },
                        "recovery": { "acknowledgeNoRecoveryPath": true }
                    }
                })),
                Some(&cookie_no_315),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_rc8, StatusCode::FORBIDDEN, "{body_rc8}");
        assert_eq!(body_rc8["errorCode"], "rc8_provider_contract_unconfirmed");

        // Recovery-availability gate (#315 inactive): enabling TOTP/Passkey WITHOUT acknowledgeNoRecoveryPath fails closed
        let (st_no_ack, _, body_no_ack) = send_json(
            &app_no_315,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": initial_rt.active_configuration_version_id,
                    "acrValuesSupported": [
                        "urn:aegaeon:acr:pwd",
                        "urn:aegaeon:acr:totp",
                        "urn:aegaeon:acr:seckey",
                        "urn:aegaeon:acr:passkey",
                        "urn:aegaeon:acr:hwk"
                    ],
                    "localPasswordAcr": "urn:aegaeon:acr:pwd",
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" }
                        },
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        }
                    }
                })),
                Some(&cookie_no_315),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_no_ack, StatusCode::FORBIDDEN, "{body_no_ack}");
        assert_eq!(body_no_ack["errorCode"], "recovery_path_unavailable");

        // WITH declarative acknowledgeNoRecoveryPath: true, initial enablement from disabled defaults succeeds WITHOUT #315!
        let (st_enable, _, body_enable) = send_json(
            &app_no_315,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": initial_rt.active_configuration_version_id,
                    "acrValuesSupported": [
                        "urn:aegaeon:acr:pwd",
                        "urn:aegaeon:acr:totp",
                        "urn:aegaeon:acr:seckey",
                        "urn:aegaeon:acr:passkey",
                        "urn:aegaeon:acr:hwk"
                    ],
                    "localPasswordAcr": "urn:aegaeon:acr:pwd",
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passwordPlusSecurityKey": { "enabled": true, "acr": "urn:aegaeon:acr:seckey" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" }
                        },
                        "minimumProfile": "passwordPlusTotp",
                        "pubKeyCredParams": [-7, -35, -8],
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        },
                        "recovery": {
                            "recoverySessionTtlSeconds": 3600,
                            "recoveryPermitTtlSeconds": 600,
                            "acknowledgeNoRecoveryPath": true
                        }
                    }
                })),
                Some(&cookie_no_315),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_enable, StatusCode::OK, "{body_enable}");
        let v2_id = Uuid::parse_str(
            body_enable["environment"]["activeConfigurationVersionId"]
                .as_str()
                .unwrap(),
        )?;

        // Reload via runtime configuration and confirm all fields round-tripped
        let reloaded_v2 = crate::runtime_configuration::load_database_runtime_configuration(
            &pool,
            &initialized.issuer_host,
        )
        .await?;
        let pure_v2 = reloaded_v2.state.policy.effective_local_auth_policy();
        assert_eq!(
            pure_v2.minimum_profile,
            Some(aegaeon_pure::local_auth::policy::LocalAuthProfile::PasswordPlusTotp)
        );
        assert!(pure_v2.passkey.multifactor_eligible);
        assert!(pure_v2.passkey.disallow_backup_eligible);

        // Policy relaxation (lowering minimumProfile to None) while #315 is INACTIVE fails closed even with allowSecurityDowngrade: true!
        let (st_relax_no_315, _, body_relax_no_315) = send_json(
            &app_no_315,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": v2_id,
                    "allowSecurityDowngrade": true,
                    "reason": "attempt relaxation without #315",
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passwordPlusSecurityKey": { "enabled": true, "acr": "urn:aegaeon:acr:seckey" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" }
                        },
                        "minimumProfile": null,
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        },
                        "recovery": {
                            "recoverySessionTtlSeconds": 3600,
                            "recoveryPermitTtlSeconds": 600,
                            "acknowledgeNoRecoveryPath": true
                        }
                    }
                })),
                Some(&cookie_no_315),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_relax_no_315, StatusCode::FORBIDDEN, "{body_relax_no_315}");
        assert_eq!(body_relax_no_315["errorCode"], "management_step_up_unavailable");

        // Pinned trust-anchor installation while #315 is INACTIVE fails closed
        let now_i64 = i64::try_from(crate::web::now_epoch_secs().unwrap())?;
        let pki = OfflineMdsTestPki::generate(now_i64);
        let (_, Some(initial_trust_etag), _) = send_json(
            &app_no_315,
            http_req(
                Method::GET,
                &format!("{base_prefix}/localAuthTrustStatus"),
                None,
                Some(&cookie_no_315),
                None,
                None,
                None,
                false,
            ),
        )
        .await?
        else {
            panic!("expected trust ETag");
        };
        let (st_anchor_no_315, _, body_anchor_no_315) = send_json(
            &app_no_315,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "label": "FIDO MDS Root",
                    "certificateDerBase64": STANDARD.encode(&pki.mds_root_der),
                    "reason": "attempt anchor install without #315"
                })),
                Some(&cookie_no_315),
                None,
                Some(&initial_trust_etag),
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_anchor_no_315, StatusCode::FORBIDDEN);
        assert_eq!(body_anchor_no_315["errorCode"], "management_step_up_unavailable");

        // ------------------------------------------------------------------
        // Phase 2: #315 ACTIVE (RegistryManagementStepUpProvider) + disjoint management RP
        // ------------------------------------------------------------------
        let step_up_registry = Arc::new(RegistryManagementStepUpProvider::new());
        let mgmt_with_315 = mgmt_no_315
            .clone()
            .with_step_up_provider(step_up_registry.clone())
            .with_management_rp_id(Some("admin.aegaeon-ops.internal".to_string()));
        let (app, cookie) = login_with_management_state(&management_pool, mgmt_with_315).await?;
        let sid = session_id_from_cookie(&cookie);

        // Status response now emits non-blocking hygiene warning because acknowledgeNoRecoveryPath is still true while #315 is active!
        let (st_status, Some(etag_t1), body_status) = send_json(
            &app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/localAuthTrustStatus"),
                None,
                Some(&cookie),
                None,
                None,
                None,
                false,
            ),
        )
        .await?
        else {
            panic!("expected trust status ETag");
        };
        assert_eq!(st_status, StatusCode::OK);
        assert_eq!(body_status["managementStepUpActive"], true);
        assert!(
            !body_status["hygieneWarnings"]
                .as_array()
                .unwrap()
                .is_empty(),
            "expected hygiene warning when acknowledgeNoRecoveryPath remains set after #315 activation"
        );

        // Password-only management session WITHOUT step-up token is STILL rejected when #315 is active!
        let (st_anchor_missing_token, _, body_missing_token) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "label": "FIDO MDS Root",
                    "certificateDerBase64": STANDARD.encode(&pki.mds_root_der),
                    "reason": "password-only session without step-up"
                })),
                Some(&cookie),
                None,
                Some(&etag_t1),
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_anchor_missing_token, StatusCode::FORBIDDEN);
        assert_eq!(body_missing_token["errorCode"], "management_step_up_required");

        // Non-phishing-resistant step-up token is ALSO rejected fail-closed!
        let now_u64 = crate::web::now_epoch_secs().unwrap();
        let (phishable_tok, _) = step_up_registry
            .issue_non_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_phishable, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "label": "FIDO MDS Root",
                    "certificateDerBase64": STANDARD.encode(&pki.mds_root_der),
                    "reason": "phishable step-up attempt"
                })),
                Some(&cookie),
                None,
                Some(&etag_t1),
                Some(&phishable_tok),
                true,
            ),
        )
        .await?;
        assert_eq!(st_phishable, StatusCode::FORBIDDEN);

        // Missing If-Match (428) and Stale If-Match (412) rejected fail-closed
        let (anchor_tok_0, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_no_if_match, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "label": "FIDO MDS Root",
                    "certificateDerBase64": STANDARD.encode(&pki.mds_root_der),
                    "reason": "missing if-match"
                })),
                Some(&cookie),
                None,
                None,
                Some(&anchor_tok_0),
                true,
            ),
        )
        .await?;
        assert_eq!(st_no_if_match, StatusCode::PRECONDITION_REQUIRED);

        // Install MDS trust anchor + attestation trust anchor WITH verified #315 step-up!
        let (anchor_tok_1, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_mds_anchor, Some(etag_t2), body_mds_anchor) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "label": "FIDO MDS Root CA",
                    "certificateDerBase64": STANDARD.encode(&pki.mds_root_der),
                    "reason": "pin initial FIDO MDS signing root"
                })),
                Some(&cookie),
                None,
                Some(&etag_t1),
                Some(&anchor_tok_1),
                true,
            ),
        )
        .await?
        else {
            panic!("expected anchor ETag");
        };
        assert_eq!(st_mds_anchor, StatusCode::CREATED, "{body_mds_anchor}");
        let mds_anchor_id = body_mds_anchor["id"].as_str().unwrap().to_string();
        let mds_anchor_digest = body_mds_anchor["sha256Digest"].as_str().unwrap().to_string();

        // Stale ETag (etag_t1) now rejected with 412 Precondition Failed
        let (anchor_tok_stale, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_stale_etag, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "attestation",
                    "label": "Hardware Attestation Root",
                    "certificateDerBase64": STANDARD.encode(&pki.att_root_der),
                    "reason": "stale etag check"
                })),
                Some(&cookie),
                None,
                Some(&etag_t1),
                Some(&anchor_tok_stale),
                true,
            ),
        )
        .await?;
        assert_eq!(st_stale_etag, StatusCode::PRECONDITION_FAILED);

        let (anchor_tok_2, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_att_anchor, Some(etag_t3), body_att_anchor) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors"),
                Some(serde_json::json!({
                    "purpose": "attestation",
                    "label": "Hardware Attestation Root CA",
                    "certificateDerBase64": STANDARD.encode(&pki.att_root_der),
                    "reason": "pin initial hardware attestation root"
                })),
                Some(&cookie),
                None,
                Some(&etag_t2),
                Some(&anchor_tok_2),
                true,
            ),
        )
        .await?
        else {
            panic!("expected anchor ETag");
        };
        assert_eq!(st_att_anchor, StatusCode::CREATED, "{body_att_anchor}");
        let att_anchor_digest = body_att_anchor["sha256Digest"].as_str().unwrap().to_string();

        // Enabling attestedHardwareKey BEFORE active MDS & CRLs are uploaded fails closed (409)!
        let hw_aaguid = "12345678-1234-5678-abcd-123456789abc";
        let (st_hw_early, _, body_hw_early) = send_json(
            &app,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": v2_id,
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passwordPlusSecurityKey": { "enabled": true, "acr": "urn:aegaeon:acr:seckey" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" },
                            "attestedHardwareKey": { "enabled": true, "acr": "urn:aegaeon:acr:hwk" }
                        },
                        "minimumProfile": "passwordPlusTotp",
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        },
                        "hardware": {
                            "disallowBackupEligible": true,
                            "allowedAaguids": [hw_aaguid]
                        },
                        "recovery": {
                            "recoverySessionTtlSeconds": 3600,
                            "recoveryPermitTtlSeconds": 600,
                            "acknowledgeNoRecoveryPath": false
                        }
                    }
                })),
                Some(&cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_hw_early, StatusCode::CONFLICT, "{body_hw_early}");

        // ------------------------------------------------------------------
        // Phase 3: #317 Service-Principal Automation for Routine MDS & CRL Refresh
        // ------------------------------------------------------------------
        // Create two API keys: one with teamAdministration (MUST NOT grant localAuthTrustRefresh)
        // and one with explicit localAuthTrustRefresh.
        let (st_ak_team, _, body_ak_team) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("/api/v1/teams/{team_id}/apiKeys"),
                Some(serde_json::json!({
                    "name": "general-team-admin-bot",
                    "capabilities": ["teamAdministration"]
                })),
                Some(&cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_ak_team, StatusCode::CREATED, "{body_ak_team}");
        let team_admin_api_key = body_ak_team["apiKeyValue"].as_str().unwrap().to_string();

        let (st_ak_trust, _, body_ak_trust) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("/api/v1/teams/{team_id}/apiKeys"),
                Some(serde_json::json!({
                    "name": "mds-crl-refresh-bot",
                    "capabilities": ["localAuthTrustRefresh"]
                })),
                Some(&cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_ak_trust, StatusCode::CREATED, "{body_ak_trust}");
        let trust_refresh_api_key = body_ak_trust["apiKeyValue"].as_str().unwrap().to_string();

        // teamAdministration API key CANNOT upload CRLs (explicit localAuthTrustRefresh required)
        let valid_mds_crl = pki.sign_crl(true, now_i64 - 3600, now_i64 + 14 * 86_400, false, false);
        let (st_wrong_ak, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthCrls"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "crlDerBase64": STANDARD.encode(&valid_mds_crl),
                    "reason": "wrong capability"
                })),
                None,
                Some(&team_admin_api_key),
                Some(&etag_t3),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_wrong_ak, StatusCode::FORBIDDEN);

        // Reject expired CRL, future thisUpdate CRL, and partial IDP CRL fail-closed
        for bad_crl in [
            pki.sign_crl(true, now_i64 - 7200, now_i64 - 60, false, false),
            pki.sign_crl(true, now_i64 + 3600, now_i64 + 86_400, false, false),
            pki.sign_crl(true, now_i64 - 3600, now_i64 + 86_400, false, true),
        ] {
            let (st_bad_crl, _, _) = send_json(
                &app,
                http_req(
                    Method::POST,
                    &format!("{base_prefix}/localAuthCrls"),
                    Some(serde_json::json!({
                        "purpose": "mds",
                        "crlDerBase64": STANDARD.encode(&bad_crl),
                        "reason": "negative control CRL"
                    })),
                    None,
                    Some(&trust_refresh_api_key),
                    Some(&etag_t3),
                    None,
                    false,
                ),
            )
            .await?;
            assert_eq!(st_bad_crl, StatusCode::BAD_REQUEST);
        }

        // Untrusted self-signed CA supplied in issuerChainDerBase64 (not chaining to
        // pinned MDS trust anchors) MUST be rejected fail-closed!
        let (st_unchained_crl, _, body_unchained_crl) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthCrls"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "crlDerBase64": STANDARD.encode(&pki.sign_crl(false, now_i64 - 3600, now_i64 + 86_400, false, false)),
                    "issuerChainDerBase64": [STANDARD.encode(&pki.att_root_der)],
                    "reason": "attempt unchained CRL issuer injection"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t3),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_unchained_crl, StatusCode::BAD_REQUEST, "{body_unchained_crl}");
        assert_eq!(body_unchained_crl["errorCode"], "invalid_or_expired_crl");

        // #317 localAuthTrustRefresh API key uploads valid MDS CRL + Attestation CRL + MDS serial=1 & serial=2 WITHOUT #315 step-up!
        let (st_crl_mds, Some(etag_t4), body_crl_mds) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthCrls"),
                Some(serde_json::json!({
                    "purpose": "mds",
                    "crlDerBase64": STANDARD.encode(&valid_mds_crl),
                    "reason": "monthly MDS CRL refresh"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t3),
                None,
                false,
            ),
        )
        .await?
        else {
            panic!("expected CRL ETag");
        };
        assert_eq!(st_crl_mds, StatusCode::CREATED, "{body_crl_mds}");
        let mds_crl_digest = body_crl_mds["digest"].as_str().unwrap().to_string();

        let valid_att_crl =
            pki.sign_crl(false, now_i64 - 3600, now_i64 + 14 * 86_400, false, false);
        let (st_crl_att, Some(etag_t5), body_crl_att) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthCrls"),
                Some(serde_json::json!({
                    "purpose": "attestation",
                    "crlDerBase64": STANDARD.encode(&valid_att_crl),
                    "reason": "monthly attestation CRL refresh"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t4),
                None,
                false,
            ),
        )
        .await?
        else {
            panic!("expected att CRL ETag");
        };
        assert_eq!(st_crl_att, StatusCode::CREATED, "{body_crl_att}");
        let att_crl_digest = body_crl_att["digest"].as_str().unwrap().to_string();

        // Stale MDS snapshot (nextUpdate in the past) rejected fail-closed
        let stale_jws = pki.sign_mds_jws(1, "2025-01-01", hw_aaguid);
        let (st_stale_mds, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthMdsSnapshots"),
                Some(serde_json::json!({
                    "compactJws": stale_jws,
                    "activate": true,
                    "reason": "stale MDS check"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t5),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_stale_mds, StatusCode::BAD_REQUEST);

        // Upload & activate MDS serial = 1, then stage & activate MDS serial = 2
        let mds_jws_v1 = pki.sign_mds_jws(1, &future_utc_date(now_i64, 30), hw_aaguid);
        let (st_mds_1, etag_t6_opt, body_mds_1) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthMdsSnapshots"),
                Some(serde_json::json!({
                    "compactJws": mds_jws_v1,
                    "activate": true,
                    "reason": "activate MDS v3.1 serial 1"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t5),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_mds_1, StatusCode::CREATED, "{body_mds_1}");
        let etag_t6 = etag_t6_opt.expect("expected MDS v1 ETag");
        assert_eq!(body_mds_1["serial"], 1);
        assert_eq!(body_mds_1["stale"], false);

        let mds_jws_v2 = pki.sign_mds_jws(2, &future_utc_date(now_i64, 30), hw_aaguid);
        let (st_mds_2_stage, etag_t7_opt, body_mds_2_stage) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthMdsSnapshots"),
                Some(serde_json::json!({
                    "compactJws": mds_jws_v2,
                    "activate": false,
                    "reason": "stage MDS v3.1 serial 2"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t6),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_mds_2_stage, StatusCode::CREATED, "{body_mds_2_stage}");
        let etag_t7 = etag_t7_opt.expect("expected MDS v2 stage ETag");
        let mds_v2_digest = body_mds_2_stage["digest"].as_str().unwrap().to_string();

        let (st_mds_2_act, etag_t8_opt, body_mds_2_act) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthMdsSnapshots/{mds_v2_digest}/activate"),
                Some(serde_json::json!({ "reason": "promote staged MDS serial 2" })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t7),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_mds_2_act, StatusCode::OK, "{body_mds_2_act}");
        let etag_t8 = etag_t8_opt.expect("expected MDS v2 activate ETag");
        assert_eq!(body_mds_2_act["serial"], 2);
        assert_eq!(body_mds_2_act["active"], true);

        // Serial rollback (re-uploading serial 1 or 2 when mdsMaxSerial == 2) rejected fail-closed!
        let rollback_jws = pki.sign_mds_jws(2, &future_utc_date(now_i64, 45), hw_aaguid);
        let (st_rollback, _, _) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthMdsSnapshots"),
                Some(serde_json::json!({
                    "compactJws": rollback_jws,
                    "activate": true,
                    "reason": "attempt non-increasing serial"
                })),
                None,
                Some(&trust_refresh_api_key),
                Some(&etag_t8),
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_rollback, StatusCode::BAD_REQUEST);

        // Retiring the active MDS root CA while needed by active MDS snapshot is rejected (409 trust_anchor_in_use)
        let (retire_tok, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::TrustAnchorsManage,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_retire_in_use, _, body_retire_in_use) = send_json(
            &app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/localAuthTrustAnchors/{mds_anchor_id}/retire"),
                Some(serde_json::json!({ "reason": "attempt retiring active root" })),
                Some(&cookie),
                None,
                Some(&etag_t8),
                Some(&retire_tok),
                true,
            ),
        )
        .await?;
        assert_eq!(st_retire_in_use, StatusCode::CONFLICT);
        assert_eq!(body_retire_in_use["errorCode"], "trust_anchor_in_use");

        // Now activating attestedHardwareKey (with exact MDS/anchor/CRL pins and cleared acknowledgeNoRecoveryPath) succeeds WITHOUT step-up (strict tightening)!
        let (st_hw_ok, _, body_hw_ok) = send_json(
            &app,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": v2_id,
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passwordPlusSecurityKey": { "enabled": true, "acr": "urn:aegaeon:acr:seckey" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" },
                            "attestedHardwareKey": { "enabled": true, "acr": "urn:aegaeon:acr:hwk" }
                        },
                        "minimumProfile": "passwordPlusTotp",
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        },
                        "hardware": {
                            "disallowBackupEligible": true,
                            "allowedAaguids": [hw_aaguid],
                            "mdsTrustAnchorDigests": [&mds_anchor_digest],
                            "attestationTrustAnchorDigests": [&att_anchor_digest],
                            "mdsSnapshotDigest": &mds_v2_digest,
                            "minimumMdsSerial": 2,
                            "crlDigests": [&mds_crl_digest, &att_crl_digest]
                        },
                        "recovery": {
                            "recoverySessionTtlSeconds": 3600,
                            "recoveryPermitTtlSeconds": 600,
                            "acknowledgeNoRecoveryPath": false
                        }
                    }
                })),
                Some(&cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_hw_ok, StatusCode::OK, "{body_hw_ok}");
        let v3_id = Uuid::parse_str(
            body_hw_ok["environment"]["activeConfigurationVersionId"]
                .as_str()
                .unwrap(),
        )?;

        // Policy relaxation WITH #315 phishing-resistant step-up succeeds (and token is single-use)!
        let (relax_tok, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                sid,
                LocalAuthManagementAction::PolicyRelax,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_relax_ok, _, body_relax_ok) = send_json(
            &app,
            http_req(
                Method::PATCH,
                &policy_uri,
                Some(serde_json::json!({
                    "baseConfigurationVersionId": v3_id,
                    "allowSecurityDowngrade": true,
                    "reason": "approved temporary minimum profile relaxation",
                    "localAuthentication": {
                        "profiles": {
                            "passwordOnly": { "enabled": true, "acr": "urn:aegaeon:acr:pwd" },
                            "passwordPlusTotp": { "enabled": true, "acr": "urn:aegaeon:acr:totp" },
                            "passwordPlusSecurityKey": { "enabled": true, "acr": "urn:aegaeon:acr:seckey" },
                            "passkeyUv": { "enabled": true, "acr": "urn:aegaeon:acr:passkey" },
                            "attestedHardwareKey": { "enabled": true, "acr": "urn:aegaeon:acr:hwk" }
                        },
                        "minimumProfile": null,
                        "passkey": {
                            "multifactorEligible": true,
                            "disallowBackupEligible": true,
                            "roleDisallowBackupEligible": ["org_admin"],
                            "requireMinimumTwoAuthenticators": true
                        },
                        "hardware": {
                            "disallowBackupEligible": true,
                            "allowedAaguids": [hw_aaguid],
                            "minimumMdsSerial": 2
                        },
                        "recovery": {
                            "recoverySessionTtlSeconds": 3600,
                            "recoveryPermitTtlSeconds": 600,
                            "acknowledgeNoRecoveryPath": false
                        }
                    }
                })),
                Some(&cookie),
                None,
                None,
                Some(&relax_tok),
                true,
            ),
        )
        .await?;
        assert_eq!(st_relax_ok, StatusCode::OK, "{body_relax_ok}");

        // ------------------------------------------------------------------
        // Phase 4: Multi-Replica Sync, Restart Staleness & Restore Anti-Rollback
        // ------------------------------------------------------------------
        let replica_a = LocalAuthTrustReplica::new("replica-01a");
        let replica_c = LocalAuthTrustReplica::new("replica-02c");
        let snap_a = replica_a
            .sync_environment(&pool, env_id, true, None, now_i64)
            .await?;
        let snap_c = replica_c
            .sync_environment(&pool, env_id, true, None, now_i64)
            .await?;
        assert_eq!(snap_a, snap_c);
        assert_eq!(snap_a.active_mds_serial, Some(2));
        assert_eq!(
            snap_a.active_mds_digest.as_deref(),
            Some(mds_v2_digest.as_str())
        );

        let (st_agree, _, body_agree) = send_json(
            &app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/localAuthTrustStatus"),
                None,
                None,
                Some(&trust_refresh_api_key),
                None,
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_agree, StatusCode::OK, "{body_agree}");
        assert_eq!(
            body_agree["replicaDigestAgreement"]["observedReplicaCount"],
            2
        );
        assert_eq!(
            body_agree["replicaDigestAgreement"]["agreeingReplicaCount"],
            2
        );
        assert_eq!(
            body_agree["replicaDigestAgreement"]["allReplicasAgree"],
            true
        );

        // Simulated restart after CRL/MDS expiry fails closed!
        let restarted_replica = LocalAuthTrustReplica::new("replica-01a");
        let stale_err = restarted_replica
            .sync_environment(&pool, env_id, true, None, now_i64 + 40 * 86_400)
            .await
            .expect_err("expired CRL/MDS must fail closed on replica restart");
        assert!(matches!(
            stale_err,
            ReplicaTrustSyncError::ExpiredOrInvalidCrl { .. }
                | ReplicaTrustSyncError::StaleOrInvalidMdsSnapshot { .. }
        ));

        // ------------------------------------------------------------------
        // Phase 5: End-User Factor Governance & #315-Protected Recovery Permits
        // (Tested through the SEPARATELY PROVISIONED least-privilege management role!)
        // ------------------------------------------------------------------
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO aegaeon.end_users (id, environment_id, subject, status)
             VALUES ($1, $2, 'alice-572', 'ACTIVE')",
        )
        .bind(user_id)
        .bind(env_id)
        .execute(&pool)
        .await?;

        // Enroll real WebAuthn handle & credential, TOTP factor, replay/lockout floor, and recovery code via runtime writer pool
        sqlx::query(
            "INSERT INTO aegaeon.end_user_webauthn_handles (environment_id, end_user_id, user_handle)
             VALUES ($1, $2, $3)",
        )
        .bind(env_id)
        .bind(user_id)
        .bind([0x77u8; 32].as_slice())
        .execute(&pool)
        .await?;
        let webauthn_factor_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO aegaeon.end_user_webauthn_credentials
               (environment_id, end_user_id, id, credential_id, cose_algorithm, public_key,
                sign_count, backup_eligible, backup_state, aaguid, rp_id_hash,
                requested_conveyance, registered_at)
             VALUES ($1, $2, $3, $4, -7, $5, 7, false, false, $6, $7, 'direct', $8)",
        )
        .bind(env_id)
        .bind(user_id)
        .bind(webauthn_factor_id)
        .bind(b"credential-raw-id-bytes".as_slice())
        .bind([0x04u8; 65].as_slice())
        .bind([0x12u8; 16].as_slice())
        .bind([0xabu8; 32].as_slice())
        .bind(now_i64)
        .execute(&pool)
        .await?;

        let wrapping_id = Uuid::new_v4();
        let wrapping_bytes = [0x5au8; 32];
        let keys = WrappingKeys {
            active: WrappingKey {
                id: wrapping_id,
                key: &wrapping_bytes,
            },
            previous: &[],
        };
        let account_factors = AccountFactors::new(pool.clone(), env_id, user_id);
        let totp_policy = crate::local_credentials::factors::TotpPolicy {
            wrapping_keys: keys,
            compatibility: aegaeon_crypto::mac::TotpCompatibility::default(),
            max_failures: NonZeroU32::new(5).unwrap(),
            lockout_seconds: NonZeroU32::new(900).unwrap(),
        };
        let raw_totp_seed = [0x33u8; 32];
        let totp_tag = aegaeon_crypto::mac::TotpKey::new(&raw_totp_seed)
            .ok_or("totp test key")?
            .tag(u64::try_from(now_i64 / 30)?);
        let totp_digits = aegaeon_pure::local_auth::totp::truncate_six(&totp_tag)
            .ok_or("totp truncate")?;
        let totp_code = format!("{totp_digits:06}");
        let totp_inc = account_factors
            .enroll_totp(
                crate::local_credentials::factors::TotpAttempt {
                    now: now_i64,
                    code: totp_code.as_bytes(),
                    policy: &totp_policy,
                },
                SeedAlgorithm::Sha256,
                zeroize::Zeroizing::new(raw_totp_seed.to_vec()),
                None,
            )
            .await?;
        // Preserve the actual enrollment step. A fixed date would eventually
        // attempt to move the durable replay floor backwards.
        let accepted_step: i64 = sqlx::query_scalar(
            "UPDATE aegaeon.end_user_totp_replay_state
             SET consecutive_failures = 2, locked_until = $3
             WHERE environment_id = $1 AND end_user_id = $2
             RETURNING last_accepted_step",
        )
        .bind(env_id)
        .bind(user_id)
        .bind(now_i64 + 600)
        .fetch_one(&pool)
        .await?;
        assert!(accepted_step >= now_i64 / 30);
        let issued_code = account_factors.issue_code().await?;

        // Open a pending lost-last-factor recovery request & mark notification_not_applicable
        let rec_session = account_factors
            .request_recovery(
                now_i64,
                NonZeroU32::new(3600).unwrap(),
                Quota::Unauthenticated(NonZeroU32::new(2).unwrap()),
                None,
            )
            .await?;
        account_factors
            .notification_not_applicable(rec_session, now_i64)
            .await?;

        // Switch router onto the SEPARATE least-privilege management role pool!
        let restricted_mgmt_pool = crate::web::test_support::test_management_pool(&pool)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        let mut restricted_mgmt_state = test_management_state()
            .with_step_up_provider(step_up_registry.clone())
            .with_management_rp_id(Some("admin.aegaeon-ops.internal".to_string()));
        restricted_mgmt_state.cfg = Arc::new(
            super::super::super::ManagementConfig::try_from_env_with_database(&restricted_mgmt_pool)
                .await?,
        );
        let (restricted_app, r_cookie) =
            login_with_management_state(&restricted_mgmt_pool, restricted_mgmt_state).await?;
        let r_sid = session_id_from_cookie(&r_cookie);

        // Inspect factors under restricted management role: metadata succeeds, zero secrets leaked!
        let (st_factors, _, body_factors) = send_json(
            &restricted_app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/users/{user_id}/factors"),
                None,
                Some(&r_cookie),
                None,
                None,
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_factors, StatusCode::OK, "{body_factors}");
        let raw_factors_str = body_factors.to_string();
        assert!(!raw_factors_str.contains(&*issued_code.secret));
        assert!(!raw_factors_str.contains("publicKey"));
        assert!(!raw_factors_str.contains("encryptedSeed"));
        assert!(!raw_factors_str.contains("verifier"));
        assert_eq!(body_factors["recoveryCodes"]["activeCount"], 1);

        // Emergency TOTP revocation succeeds WITHOUT #315 step-up, advances security_revision,
        // does NOT advance organization_identity_revision, and PRESERVES end_user_totp_replay_state!
        let org_rev_before: i64 = sqlx::query_scalar(
            "SELECT organization_identity_revision FROM aegaeon.end_users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        let (st_rev_totp, _, body_rev_totp) = send_json(
            &restricted_app,
            http_req(
                Method::POST,
                &format!(
                    "{base_prefix}/users/{user_id}/factors/totp/{}/revoke",
                    totp_inc.id
                ),
                Some(serde_json::json!({
                    "expectedSecurityRevision": totp_inc.revision,
                    "reason": "suspected authenticator app compromise"
                })),
                Some(&r_cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_rev_totp, StatusCode::OK, "{body_rev_totp}");
        assert_eq!(body_rev_totp["totpFactors"][0]["status"], "REVOKED");
        assert_eq!(
            body_rev_totp["totpFactors"][0]["securityRevision"],
            totp_inc.revision + 1
        );

        let org_rev_after_single: i64 = sqlx::query_scalar(
            "SELECT organization_identity_revision FROM aegaeon.end_users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(org_rev_after_single, org_rev_before);

        let replay_row: (Option<i64>, i32) = sqlx::query_as(
            "SELECT last_accepted_step, consecutive_failures
             FROM aegaeon.end_user_totp_replay_state
             WHERE environment_id = $1 AND end_user_id = $2",
        )
        .bind(env_id)
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(replay_row, (Some(accepted_step), 2));

        // Exact-request_id recovery inspection & permit issuance:
        // 1. Listing endpoint does NOT exist (404/405) and account-name lookup fails (400)
        let (st_list_rec, _, _) = send_json(
            &restricted_app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/recovery-requests"),
                None,
                Some(&r_cookie),
                None,
                None,
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_list_rec, StatusCode::NOT_FOUND);

        let (read_rec_tok_bad, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                r_sid,
                LocalAuthManagementAction::RecoveryRequestsRead,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_name_lookup, _, _) = send_json(
            &restricted_app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/recovery-requests/alice-572"),
                None,
                Some(&r_cookie),
                None,
                None,
                Some(&read_rec_tok_bad),
                false,
            ),
        )
        .await?;
        assert_eq!(st_name_lookup, StatusCode::BAD_REQUEST);

        // 2. Without #315 step-up token, recovery lookup & permit issuance fail closed (403)!
        let (st_rec_no_stepup, _, _) = send_json(
            &restricted_app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/recovery-requests/{}", rec_session.request_id),
                None,
                Some(&r_cookie),
                None,
                None,
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(st_rec_no_stepup, StatusCode::FORBIDDEN);

        // 3. Exact request_id lookup WITH #315 step-up succeeds and NEVER exposes recovery_session_id!
        let (read_rec_tok, _) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                r_sid,
                LocalAuthManagementAction::RecoveryRequestsRead,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_rec_get, rec_etag_opt, body_rec_get) = send_json(
            &restricted_app,
            http_req(
                Method::GET,
                &format!("{base_prefix}/recovery-requests/{}", rec_session.request_id),
                None,
                Some(&r_cookie),
                None,
                None,
                Some(&read_rec_tok),
                false,
            ),
        )
        .await?;
        assert_eq!(st_rec_get, StatusCode::OK, "{body_rec_get}");
        let rec_etag = rec_etag_opt.expect("expected recovery ETag");
        assert!(!body_rec_get
            .to_string()
            .contains(&rec_session.session_id.to_string()));
        assert_eq!(body_rec_get["subject"], "alice-572");
        assert_eq!(body_rec_get["permitIssued"], false);

        // 4. Issue single-use recovery permit WITH #315 step-up & exact If-Match!
        let (issue_rec_tok, issue_evidence_id) = step_up_registry
            .issue_phishing_resistant_token(
                owner_id,
                r_sid,
                LocalAuthManagementAction::RecoveryPermitsIssue,
                env_id,
                now_u64,
                300,
            )
            .unwrap();
        let (st_permit, _, body_permit) = send_json(
            &restricted_app,
            http_req(
                Method::POST,
                &format!(
                    "{base_prefix}/recovery-requests/{}/permit",
                    rec_session.request_id
                ),
                Some(serde_json::json!({
                    "purpose": "webauthn",
                    "permitTtlSeconds": 300,
                    "reason": "verified government photo ID via live video call"
                })),
                Some(&r_cookie),
                None,
                Some(&rec_etag),
                Some(&issue_rec_tok),
                true,
            ),
        )
        .await?;
        assert_eq!(st_permit, StatusCode::CREATED, "{body_permit}");
        assert!(!body_permit
            .to_string()
            .contains(&rec_session.session_id.to_string()));
        assert_eq!(
            body_permit["approvalEvidenceId"],
            issue_evidence_id.to_string()
        );
        let approved_at = body_permit["approvedAtEpochSecs"].as_i64().unwrap();
        let permit_exp = body_permit["expiresAtEpochSecs"].as_i64().unwrap();
        assert_eq!(permit_exp, rec_session.expires_at.min(approved_at + 300));

        // Verify the end-user's authenticated recovery session can redeem the issued permit!
        let verified_permit = account_factors
            .enrollment_permit(rec_session, FactorKind::WebAuthn, approved_at)
            .await?;
        assert_eq!(verified_permit.expires_at, permit_exp);

        // 5. Explicit revokeAll retires remaining WebAuthn factor, recovery codes, and open recovery requests,
        //    advances organization_identity_revision, and STILL preserves end_user_totp_replay_state!
        let (st_rev_all, _, body_rev_all) = send_json(
            &restricted_app,
            http_req(
                Method::POST,
                &format!("{base_prefix}/users/{user_id}/factors/revokeAll"),
                Some(serde_json::json!({
                    "reason": "account-wide emergency containment"
                })),
                Some(&r_cookie),
                None,
                None,
                None,
                true,
            ),
        )
        .await?;
        assert_eq!(st_rev_all, StatusCode::OK, "{body_rev_all}");
        assert_eq!(body_rev_all["webauthnCredentials"][0]["status"], "REVOKED");
        assert_eq!(body_rev_all["recoveryCodes"]["activeCount"], 0);
        assert_eq!(body_rev_all["recoveryCodes"]["revokedCount"], 1);

        let org_rev_after_all: i64 = sqlx::query_scalar(
            "SELECT organization_identity_revision FROM aegaeon.end_users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(org_rev_after_all, org_rev_before + 1);

        let replay_row_after_all: (Option<i64>, i32) = sqlx::query_as(
            "SELECT last_accepted_step, consecutive_failures
             FROM aegaeon.end_user_totp_replay_state
             WHERE environment_id = $1 AND end_user_id = $2",
        )
        .bind(env_id)
        .bind(user_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(replay_row_after_all, (Some(accepted_step), 2));

        restricted_mgmt_pool.close().await;
        Ok(())
    }
    .await;
    finish(result, cleanup(control, pool, &name).await)
}

#[test]
fn offline_mds_test_pki_verifies_and_enforces_crl_revocation() {
    let now = 1_798_600_000_i64;
    let pki = OfflineMdsTestPki::generate(now);
    let crl_ok = pki.sign_crl(true, now - 3600, now + 14 * 86_400, false, false);
    let crl_revoked = pki.sign_crl(true, now - 3600, now + 14 * 86_400, true, false);
    let jws = pki.sign_mds_jws(
        1,
        &future_utc_date(now, 30),
        "12345678-1234-5678-abcd-123456789abc",
    );
    let roots = [pki.mds_root_der.as_slice()];
    let crls_ok = [crl_ok.as_slice()];
    let snap = crate::local_auth_verifier::Snapshot::verify(
        jws.as_bytes(),
        0,
        now,
        crate::local_auth_verifier::Trust {
            roots: &roots,
            crls: &crls_ok,
        },
    )
    .expect("valid offline MDS JWS must verify");
    assert_eq!(snap.serial(), 1);
    assert_eq!(snap.model_count(), 1);

    let crls_rev = [crl_revoked.as_slice()];
    assert!(
        crate::local_auth_verifier::Snapshot::verify(
            jws.as_bytes(),
            0,
            now,
            crate::local_auth_verifier::Trust {
                roots: &roots,
                crls: &crls_rev,
            },
        )
        .is_none(),
        "revoked MDS signer must fail closed"
    );
}
