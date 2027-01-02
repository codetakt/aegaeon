//! Synthetic, ephemeral PKI. The batch key only reaches the test authenticator.
use super::*;
use crate::local_auth_verifier::{inspect_and_authenticate_crl_der, inspect_trust_anchor_der};
use base64::engine::general_purpose::STANDARD;

#[derive(Deserialize, serde::Serialize)]
pub(super) struct Pki {
    pub model: Uuid,
    roots: [String; 2],
    crls: [String; 2],
    pub mds: String,
    expires: i64,
    leaf: String,
    key: String,
    pub not_after: i64,
}

pub(super) async fn provision(pool: &sqlx::PgPool, env: Uuid) -> TestResult<Pki> {
    let file = "tests/organizations/webauthn_pki.py";
    let path = if std::path::Path::new(file).is_file() {
        file.to_owned()
    } else {
        format!("../../{file}")
    };
    let bytes = Command::new("python3")
        .arg(path)
        .stderr(Stdio::inherit())
        .output()?;
    assert!(bytes.status.success(), "cannot create synthetic PKI");
    let p: Pki = serde_json::from_slice(&bytes.stdout)?;
    let admin = crate::web::test_support::test_admin_pool(pool).await?;
    let mut tx = admin.begin().await?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    for (index, purpose) in ["mds", "attestation"].into_iter().enumerate() {
        let der = STANDARD.decode(&p.roots[index])?;
        let crl = STANDARD.decode(&p.crls[index])?;
        let a = inspect_trust_anchor_der(&der, now).ok_or("invalid fixture anchor")?;
        let c = inspect_and_authenticate_crl_der(&crl, &[&der], &[], &[&crl], now)
            .ok_or("invalid fixture CRL")?;
        sqlx::query(
            "INSERT INTO aegaeon.environment_local_auth_trust_anchors
            (environment_id,purpose,label,sha256_digest,certificate_der,subject_der_sha256,
            spki_der_sha256,not_before_epoch_secs,not_after_epoch_secs)
            VALUES ($1,$2,$2,encode(sha256($3),'hex'),$3,encode($4,'hex'),encode($5,'hex'),$6,$7)",
        )
        .bind(env)
        .bind(purpose)
        .bind(der)
        .bind(a.subject_der_sha256.as_slice())
        .bind(a.spki_der_sha256.as_slice())
        .bind(a.not_before_epoch_secs)
        .bind(a.not_after_epoch_secs)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO aegaeon.environment_local_auth_crls
            (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,
            crl_der,crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs)
            VALUES ($1,$2,encode($3,'hex'),$4,encode(sha256($5),'hex'),$5,$6,'{}'::bytea[],$7,$8)",
        )
        .bind(env)
        .bind(purpose)
        .bind(c.issuer_der_sha256.as_slice())
        .bind(&c.issuer_display)
        .bind(crl)
        .bind(c.crl_number.as_slice())
        .bind(c.this_update_epoch_secs)
        .bind(c.next_update_epoch_secs)
        .execute(&mut *tx)
        .await?;
    }
    // Insertion of each CRL advances its own high-water mark in the
    // protected history trigger. Check the actual records created by it.
    let marks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.environment_local_auth_crl_highwater
          JOIN aegaeon.environment_local_auth_crls
          USING (environment_id,purpose,issuer_der_sha256,crl_number,this_update_epoch_secs)
          WHERE environment_id=$1 AND active",
    )
    .bind(env)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(marks, 2);
    sqlx::query("INSERT INTO aegaeon.environment_local_auth_mds_snapshots
        (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,active,activated_at)
        VALUES ($1,encode(sha256($2),'hex'),1,$3,1,$2,true,clock_timestamp())")
        .bind(env).bind(p.mds.as_bytes()).bind(p.expires).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO aegaeon.environment_local_auth_trust_state
        (environment_id,mds_max_serial,active_mds_digest,active_mds_serial)
        VALUES ($1,1,encode(sha256($2),'hex'),1)
        ON CONFLICT (environment_id) DO UPDATE SET revision=environment_local_auth_trust_state.revision+1,
        mds_max_serial=1,active_mds_digest=EXCLUDED.active_mds_digest,active_mds_serial=1")
        .bind(env).bind(p.mds.as_bytes()).execute(&mut *tx).await?;
    tx.commit().await?;
    admin.close().await;
    Ok(p)
}
