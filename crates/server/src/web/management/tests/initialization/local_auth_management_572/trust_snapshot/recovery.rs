use super::*;
use crate::web::management::local_auth_trust::{CRL_LIMIT, MDS_LIMIT};

async fn wait_until(deadline: i64) -> TestResult {
    while i64::try_from(crate::web::now_epoch_secs()?)? < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

async fn prepare_required(
    f: &Fixture,
    expires: i64,
    expire_attestation: bool,
    pin_root: bool,
) -> TestResult {
    f.anchor(LocalAuthTrustPurpose::Mds, &f.pki.mds_root_der)
        .await?;
    let crl = f.pki.sign_crl(true, f.now - 3600, expires, false, false);
    f.accepted(LocalAuthTrustPurpose::Mds, &crl, &[], 1).await?;
    let (status, _, body) = upload_mds(f, 1).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    if pin_root {
        f.anchor(LocalAuthTrustPurpose::Attestation, &f.pki.att_root_der)
            .await?;
    }
    let crl = f.pki.sign_crl(
        false,
        f.now - 3600,
        if expire_attestation {
            expires
        } else {
            f.now + 86400
        },
        false,
        false,
    );
    f.accepted(LocalAuthTrustPurpose::Attestation, &crl, &[], 1)
        .await?;
    configure_hardware(f, false).await
}

async fn route_status(app: &axum::Router, path: &str) -> TestResult<StatusCode> {
    Ok(app
        .clone()
        .oneshot(http_req(
            Method::GET,
            path,
            None,
            None,
            None,
            None,
            None,
            false,
        ))
        .await?
        .status())
}

pub(super) fn assert_gauge(environment: Uuid, name: &str, check: impl FnOnce(f64) -> bool) {
    let label = environment.to_string();
    let metrics = prometheus::gather();
    let sample = metrics
        .iter()
        .find(|f| f.name() == name)
        .expect("registered metric")
        .get_metric()
        .iter()
        .find(|m| m.get_label().iter().any(|pair| pair.value() == label))
        .expect("environment sample");
    assert!(check(sample.get_gauge().value()), "{name}");
}

async fn refresh_from_recovery_router(f: &Fixture, app: &axum::Router, mds: bool) -> TestResult {
    let (status, etag, body) = send_json(
        app,
        http_req(
            Method::GET,
            &format!("{}/localAuthTrustStatus", f.base()),
            None,
            Some(&f.cookie),
            None,
            None,
            None,
            false,
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let crl = f
        .pki
        .sign_crl_with_number(mds, f.now - 60, f.now + 86400, false, false, 2);
    let purpose = if mds {
        LocalAuthTrustPurpose::Mds
    } else {
        LocalAuthTrustPurpose::Attestation
    };
    let (status,_,body)=send_json(app,http_req(Method::POST,
        &format!("{}/localAuthCrls",f.base()),Some(json!({
        "purpose":purpose,"crlDerBase64":STANDARD.encode(crl),"reason":"Restore issuer freshness"
    })),Some(&f.cookie),None,etag.as_deref(),None,true)).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_required_expired_restart_recovers_via_management_only() -> ManagementTestResult {
    with_fixture(async |f| {
        let expires = f.now + 6;
        prepare_required(f, expires, true, true).await?;
        let mut state = app_for_environment(f).await?;
        let policy =
            crate::web::management::configuration_version_store::load_environment_policy_document(
                &f.management,
                f.environment,
                "test-startup",
            )
            .await
            .map_err(|r| format!("policy {}", r.status()))?;
        state.management.local_auth_runtime_policy = Some(Arc::new(policy));
        let expected = state.management.cfg.local_auth_expected_replica_ids.clone();
        let peer = LocalAuthTrustReplica::new("review-replica-b").with_expected(&expected);
        state.management.local_auth_trust_replica = Some(Arc::new(
            LocalAuthTrustReplica::new("review-replica-a").with_expected(&expected),
        ));
        wait_until(expires).await?;
        state.refresh_local_auth_trust().await?;
        assert!(!state.runtime_restart.is_requested());
        assert_gauge(f.environment, "aegaeon_webauthn_crl_expired", |v| v > 0.0);
        assert_gauge(
            f.environment,
            "aegaeon_webauthn_crl_min_seconds_until_expired",
            |v| v <= 0.0,
        );
        let app = crate::web::build_router(state.clone());
        assert_eq!(route_status(&app, "/health").await?, StatusCode::OK);
        for mds in [true, false] {
            assert_eq!(
                route_status(&app, "/ready").await?,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                route_status(&app, "/authorize").await?,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(state.local_auth_trust_inputs().await.is_err());
            refresh_from_recovery_router(f, &app, mds).await?;
            state.refresh_local_auth_trust().await?;
        }
        assert!(!state.local_auth_serving_ready());
        peer.sync_environment(
            &f.pool,
            f.environment,
            true,
            None,
            i64::try_from(crate::web::now_epoch_secs()?)?,
        )
        .await?;
        state.refresh_local_auth_trust().await?;
        assert!(state.local_auth_serving_ready());
        assert_eq!(route_status(&app, "/ready").await?, StatusCode::NO_CONTENT);
        state
            .local_auth_trust_inputs()
            .await?
            .with_verified_hardware_trust(|_, _| ())?;
        assert_gauge(f.environment, "aegaeon_webauthn_crl_expired", |v| {
            v.abs() < f64::EPSILON
        });
        let mut disconnected = state.clone();
        disconnected.db_pool =
            PgPoolOptions::new().connect_lazy_with((*state.db_pool.connect_options()).clone());
        disconnected.db_pool.close().await;
        disconnected.refresh_local_auth_trust().await?;
        assert!(!state.local_auth_serving_ready());
        assert!(!state.runtime_restart.is_requested());
        state.refresh_local_auth_trust().await?;
        assert!(state.local_auth_serving_ready());
        state.db_pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_required_expired_mds_and_crl_repair_in_order() -> ManagementTestResult {
    with_fixture(async |f| {
        let expires=f.now+5;
        prepare_required(f,expires,true,false).await?;
        // Seed a signed snapshot whose UTC date boundary has already passed.
        let mut tx=f.admin.begin().await?;
        let jws = f.pki.sign_mds_jws(2,&future_utc_date(f.now,0),MODEL);
        let digest=crate::web::management::sha256_hex(jws.as_bytes());
        sqlx::query("UPDATE aegaeon.environment_local_auth_mds_snapshots SET active=false WHERE environment_id=$1 AND active")
            .bind(f.environment).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO aegaeon.environment_local_auth_mds_snapshots
            (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,active,
             staged_by_administrator_id,activated_by_administrator_id,activated_at)
            VALUES ($1,$2,2,$3,1,$4,true,$5,$5,clock_timestamp())")
            .bind(f.environment).bind(&digest).bind(f.now.div_euclid(86400)*86400)
            .bind(jws.as_bytes()).bind(f.owner).execute(&mut *tx).await?;
        sqlx::query("UPDATE aegaeon.environment_local_auth_trust_state SET revision=revision+1,
            mds_max_serial=2,active_mds_serial=2,active_mds_digest=$2 WHERE environment_id=$1")
            .bind(f.environment).bind(digest).execute(&mut *tx).await?;
        tx.commit().await?;
        wait_until(expires).await?;
        let replica=LocalAuthTrustReplica::new("restoring");
        let now=i64::try_from(crate::web::now_epoch_secs()?)?;
        assert!(matches!(replica.sync_environment(&f.pool,f.environment,true,None,now).await,Err(ReplicaTrustSyncError::ExpiredMaterial)));
        assert_gauge(f.environment,"aegaeon_webauthn_mds_stale",|v|v>0.0);
        assert_gauge(f.environment,"aegaeon_webauthn_mds_seconds_until_stale",|v|v<=0.0);
        let crl=f.pki.sign_crl_with_number(true,f.now-60,f.now+86400,false,false,2);
        f.accepted(LocalAuthTrustPurpose::Mds,&crl,&[],2).await?;
        assert!(replica.sync_environment(&f.pool,f.environment,true,None,now).await.is_err());
        // The attestation issuer has no pinned root. Only a fresh, signed MDS
        // can authenticate its new list, even though the old list is expired.
        let next=f.pki.sign_crl_with_number(false,f.now-60,f.now+86400,false,false,2);
        let (status,_,body)=f.refresh(LocalAuthTrustPurpose::Attestation,&next,&[]).await?;
        assert_eq!(status,StatusCode::CONFLICT,"{body}");
        let (status,_,body)=upload_mds(f,3).await?;
        assert_eq!(status,StatusCode::CREATED,"{body}");
        assert!(replica.sync_environment(&f.pool,f.environment,true,None,now).await.is_err());
        f.accepted(LocalAuthTrustPurpose::Attestation,&next,&[],2).await?;
        replica.sync_environment(&f.pool,f.environment,true,None,now).await?;
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_bounded_offline_uploads_and_step_up_preflight() -> ManagementTestResult {
    with_fixture(async |f| {
        let path=format!("{}/localAuthTrustAnchors",f.base());
        let mut req=http_req(Method::OPTIONS,&path,None,None,None,None,None,false);
        req.headers_mut().insert("origin","https://admin.aegaeon.test".parse()?);
        req.headers_mut().insert("access-control-request-method","POST".parse()?);
        req.headers_mut().insert("access-control-request-headers",MANAGEMENT_STEP_UP_HEADER.parse()?);
        let resp=f.app.clone().oneshot(req).await?;
        assert!(resp.status().is_success());
        assert_eq!(resp.headers()["access-control-allow-origin"],"https://admin.aegaeon.test");
        assert!(resp.headers()["access-control-allow-headers"].to_str()?.split(',')
            .any(|h|h.trim()==MANAGEMENT_STEP_UP_HEADER));
        f.anchor(LocalAuthTrustPurpose::Mds,&f.pki.mds_root_der).await?;
        // Keep the signed fixtures small. JSON whitespace counts against both
        // HTTP limits and leaves the authenticated bytes unchanged.
        let crl=f.pki.sign_crl(true,f.now-3600,f.now+86400,false,false);
        let mds=f.pki.sign_mds_jws(1,&future_utc_date(f.now,14),MODEL);
        for (route,limit,body) in [
            ("localAuthCrls",CRL_LIMIT,json!({"purpose":LocalAuthTrustPurpose::Mds,"crlDerBase64":STANDARD.encode(crl),"reason":"Upload revocations"})),
            ("localAuthMdsSnapshots",MDS_LIMIT,json!({"compactJws":mds,"activate":true,"reason":"Upload signed metadata"})),
            ("localAuthTrustAnchors",2*1024*1024,json!({})),
        ] {
            let (etag,_)=f.status().await?;
            for (size,expected) in [(limit+1,StatusCode::PAYLOAD_TOO_LARGE),(2*1024*1024+1,StatusCode::CREATED)] {
                if expected==StatusCode::CREATED && route=="localAuthTrustAnchors" {continue;}
                let mut req=http_req(Method::POST,&format!("{}/{route}",f.base()),Some(body.clone()),Some(&f.cookie),None,Some(&etag),None,true);
                let mut bytes=serde_json::to_vec(&body)?;
                bytes.resize(size,b' ');
                *req.body_mut()=Body::from(bytes);
                let (status,_,result)=send_json(&f.app,req).await?;
                assert_eq!(status,expected,"{route}: {result}");
            }
        }
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_credential_and_upload_deadlines_survive_lock_wait() -> ManagementTestResult {
    with_fixture(async |f| {
        f.anchor(LocalAuthTrustPurpose::Mds,&f.pki.mds_root_der).await?;
        let (status,_,body)=send_json(&f.app,http_req(Method::POST,&format!("/api/v1/teams/{}/apiKeys",f.team),
            Some(json!({"name":"renewal-worker","capabilities":["localAuthTrustRefresh"]})),Some(&f.cookie),None,None,None,true)).await?;
        assert_eq!(status,StatusCode::CREATED,"{body}");
        let key=body["apiKeyValue"].as_str().ok_or("API key")?;
        let (etag,_)=f.status().await?;
        let before=f.durable_state().await?;
        let expires=i64::try_from(crate::web::now_epoch_secs()?)?+5;
        sqlx::query("UPDATE aegaeon.api_keys SET expires_at=to_timestamp($1::bigint) WHERE team_id=$2")
            .bind(expires).bind(f.team).execute(&f.admin).await?;
        let mut lock=f.admin.begin().await?;
        sqlx::query("SELECT id FROM aegaeon.environments WHERE id=$1 FOR UPDATE")
            .bind(f.environment).execute(&mut *lock).await?;
        let request=|machine:bool| {
            let crl=f.pki.sign_crl(true,f.now-3600,if machine{f.now+86400}else{expires},false,false);
            http_req(Method::POST,&format!("{}/localAuthCrls",f.base()),
                Some(json!({"purpose":LocalAuthTrustPurpose::Mds,"crlDerBase64":STANDARD.encode(crl),"reason":"Test expiry during lock wait"})),
                (!machine).then_some(f.cookie.as_str()),machine.then_some(key),Some(&etag),None,!machine)
        };
        let wait=async {
            wait_until(expires).await?;
            let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'")
                .fetch_one(&f.admin).await?;
            lock.rollback().await?;
            Ok::<_,Box<dyn std::error::Error>>(waiting)
        };
        let (human,machine,waiting)=tokio::join!(send_json(&f.app,request(false)),send_json(&f.app,request(true)),wait);
        assert!(waiting? >= 2);
        let (status,_,response)=human?;
        assert_eq!(status,StatusCode::BAD_REQUEST,"{response}");
        assert_eq!(response["errorCode"],"invalid_or_expired_crl");
        let (status,_,response)=machine?;
        assert_eq!(status,StatusCode::UNAUTHORIZED,"{response}");
        assert_eq!(before,f.durable_state().await?);
        Ok(())
    }).await
}
