//! Signed CRL refresh through the real API and independent database guards.
use super::*;
use crate::management::types::LocalAuthTrustPurpose;
use serde_json::{json, Value};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) struct Fixture {
    pub app: axum::Router,
    pub pool: PgPool,
    pub management: PgPool,
    pub control_plane: crate::web::management::ManagementState,
    pub admin: PgPool,
    pub registry: Arc<RegistryManagementStepUpProvider>,
    pub cookie: String,
    pub team: Uuid,
    pub environment: Uuid,
    pub owner: Uuid,
    pub now: i64,
    pub pki: OfflineMdsTestPki,
}

pub(super) async fn with_fixture(
    action: impl AsyncFnOnce(&Fixture) -> ManagementTestResult,
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result = async {
        let initialized = initialize_management(&pool, &input()).await?;
        let admin = crate::web::test_support::test_admin_pool(&pool).await?;
        let management = crate::web::test_support::test_management_pool(&pool).await?;
        let registry = Arc::new(RegistryManagementStepUpProvider::new());
        let mut state = test_management_state().with_step_up_provider(registry.clone());
        state.cfg = Arc::new(
            crate::web::management::ManagementConfig::try_from_env_with_database(&management)
                .await?,
        );
        Arc::make_mut(&mut state.cfg).local_auth_expected_replica_ids =
            vec!["review-replica-a".into(), "review-replica-b".into()];
        state = state.with_management_rp_id(Some("admin.control.example".into()));
        let (app, cookie) = login_with_management_state(&management, state.clone()).await?;
        let now = i64::try_from(crate::web::now_epoch_secs()?)?;
        let fixture = Fixture {
            app,
            pool: pool.clone(),
            management,
            control_plane: state,
            admin,
            registry,
            cookie,
            team: initialized.team_id,
            environment: initialized.environment_id,
            owner: initialized.administrator_id,
            now,
            pki: OfflineMdsTestPki::generate(now),
        };
        let result = action(&fixture).await;
        fixture.management.close().await;
        fixture.admin.close().await;
        result
    }
    .await;
    finish(result, cleanup(control, pool, &name).await)
}

impl Fixture {
    pub(super) fn base(&self) -> String {
        format!(
            "/api/v1/teams/{}/environments/{}",
            self.team, self.environment
        )
    }

    pub(super) fn token(&self, action: LocalAuthManagementAction) -> TestResult<String> {
        Ok(self
            .registry
            .issue_phishing_resistant_token(
                self.owner,
                session_id_from_cookie(&self.cookie),
                action,
                self.environment,
                crate::web::now_epoch_secs()?,
                300,
            )?
            .0)
    }

    pub(super) async fn status(&self) -> TestResult<(String, Value)> {
        let (status, etag, body) = send_json(
            &self.app,
            http_req(
                Method::GET,
                &format!("{}/localAuthTrustStatus", self.base()),
                None,
                Some(&self.cookie),
                None,
                None,
                None,
                false,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok((etag.ok_or("trust ETag")?, body))
    }

    pub(super) async fn anchor(
        &self,
        purpose: LocalAuthTrustPurpose,
        der: &[u8],
    ) -> TestResult<String> {
        let (etag, _) = self.status().await?;
        let token = self.token(LocalAuthManagementAction::TrustAnchorsManage)?;
        let (status,_,body)=send_json(&self.app,http_req(Method::POST,
            &format!("{}/localAuthTrustAnchors",self.base()),
            Some(json!({"purpose":purpose,"label":"Offline test anchor","certificateDerBase64":STANDARD.encode(der),"reason":"Install reviewed test trust"})),
            Some(&self.cookie),None,Some(&etag),Some(&token),true)).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        Ok(body["id"].as_str().ok_or("anchor id")?.into())
    }

    pub(super) async fn refresh(
        &self,
        purpose: LocalAuthTrustPurpose,
        der: &[u8],
        chain: &[&[u8]],
    ) -> TestResult<(StatusCode, Option<String>, Value)> {
        let (etag, _) = self.status().await?;
        Ok(send_json(&self.app,http_req(Method::POST,
            &format!("{}/localAuthCrls",self.base()),Some(json!({
                "purpose":purpose,"crlDerBase64":STANDARD.encode(der),
                "issuerChainDerBase64":chain.iter().map(|der|STANDARD.encode(der)).collect::<Vec<_>>(),
                "reason":"Refresh reviewed test revocations"})),
            Some(&self.cookie),None,Some(&etag),None,true)).await?)
    }

    pub(super) async fn accepted(
        &self,
        purpose: LocalAuthTrustPurpose,
        der: &[u8],
        chain: &[&[u8]],
        number: u64,
    ) -> TestResult {
        let (status, _, body) = self.refresh(purpose, der, chain).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["crlNumber"], number.to_string());
        Ok(())
    }

    pub(super) async fn durable_state(&self) -> TestResult<Value> {
        Ok(sqlx::query_scalar("SELECT jsonb_build_object(
            'state',(SELECT to_jsonb(s) FROM aegaeon.environment_local_auth_trust_state s WHERE environment_id=$1),
            'crlHighWater',(SELECT coalesce(jsonb_agg(to_jsonb(h) ORDER BY purpose,issuer_der_sha256),'[]'::jsonb) FROM aegaeon.environment_local_auth_crl_highwater h WHERE environment_id=$1),
            'anchors',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY id),'[]'::jsonb) FROM aegaeon.environment_local_auth_trust_anchors a WHERE environment_id=$1),
            'mds',(SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY sha256_digest),'[]'::jsonb) FROM aegaeon.environment_local_auth_mds_snapshots m WHERE environment_id=$1),
            'crls',(SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY id),'[]'::jsonb) FROM aegaeon.environment_local_auth_crls c WHERE environment_id=$1))")
            .bind(self.environment).fetch_one(&self.management).await?)
    }
}

async fn reject_unchanged(f: &Fixture, der: &[u8]) -> TestResult {
    let before = f.durable_state().await?;
    let (status, _, body) = f.refresh(LocalAuthTrustPurpose::Mds, der, &[]).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["errorCode"], "crl_rollback_rejected");
    assert_eq!(
        f.durable_state().await?,
        before,
        "rejected refresh must preserve revision and active material"
    );
    Ok(())
}

async fn direct_insert_rollback(f: &Fixture, old_der: &[u8]) -> TestResult {
    let before = f.durable_state().await?;
    let mut tx = f.management.begin().await?;
    sqlx::query("UPDATE aegaeon.environment_local_auth_crls SET active=false,superseded_at=clock_timestamp() WHERE environment_id=$1 AND purpose='mds' AND active")
        .bind(f.environment).execute(&mut *tx).await?;
    let mut number = [0u8; 20];
    number[19] = 9;
    let result=sqlx::query("INSERT INTO aegaeon.environment_local_auth_crls
        (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,crl_der,
         this_update_epoch_secs,next_update_epoch_secs,crl_number,issuer_chain_der,active,uploaded_by_administrator_id)
        SELECT environment_id,purpose,issuer_der_sha256,issuer_display,$2,$3,$4,$5,$6,issuer_chain_der,true,$7
        FROM aegaeon.environment_local_auth_crls WHERE environment_id=$1 AND purpose='mds'
        ORDER BY crl_number DESC LIMIT 1")
        .bind(f.environment).bind(crate::web::management::sha256_hex(old_der)).bind(old_der)
        .bind(f.now-1800).bind(f.now+86_400).bind(number.as_slice()).bind(f.owner)
        .execute(&mut *tx).await;
    let error = result.expect_err("direct writer must not bypass CRL high-water guard");
    let database = error
        .as_database_error()
        .ok_or("expected database guard rejection")?;
    assert_eq!(database.code().as_deref(), Some("P0001"));
    assert_eq!(
        database.message(),
        "local auth CRL rollback or replay rejected"
    );
    tx.rollback().await?;
    assert_eq!(f.durable_state().await?, before);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_crl_number_and_time_monotonicity_rejects_api_and_sql_rollback(
) -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Mds, &f.pki.mds_root_der)
            .await?;
        let valid =
            f.pki
                .sign_crl_with_number(true, f.now - 3600, f.now + 86_400, false, false, 10);
        f.accepted(LocalAuthTrustPurpose::Mds, &valid, &[], 10)
            .await?;
        for (number, this_update) in [(9, f.now - 1800), (10, f.now - 1800), (11, f.now - 7200)] {
            let old =
                f.pki
                    .sign_crl_with_number(true, this_update, f.now + 86_400, false, false, number);
            reject_unchanged(f, &old).await?;
        }
        let new = f
            .pki
            .sign_crl_with_number(true, f.now - 1800, f.now + 86_400, false, false, 11);
        f.accepted(LocalAuthTrustPurpose::Mds, &new, &[], 11)
            .await?;
        let old = f
            .pki
            .sign_crl_with_number(true, f.now - 1800, f.now + 86_400, false, false, 9);
        direct_insert_rollback(f, &old).await?;
        let large =
            f.pki
                .sign_crl_with_number(true, f.now - 900, f.now + 86_400, false, false, u64::MAX);
        f.accepted(LocalAuthTrustPurpose::Mds, &large, &[], u64::MAX)
            .await
    })
    .await
}
