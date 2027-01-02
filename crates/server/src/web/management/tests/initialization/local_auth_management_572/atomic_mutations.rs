//! Actual restricted-role PostgreSQL rollback and authorization serialization.
use super::*;
use std::time::Duration;

struct Fixture {
    app: axum::Router,
    pool: PgPool,
    management: PgPool,
    admin: PgPool,
    registry: Arc<RegistryManagementStepUpProvider>,
    cookie: String,
    team: Uuid,
    environment: Uuid,
    administrator: Uuid,
    user: Uuid,
    factor: Uuid,
    recovery: crate::local_credentials::factors::RecoverySession,
}

async fn with_fixture(
    action: impl AsyncFnOnce(&Fixture) -> ManagementTestResult,
) -> ManagementTestResult {
    let (control, pool, name) = database().await?;
    let result: ManagementTestResult = async {
        let init = initialize_management(&pool, &input()).await?;
        let admin = crate::web::test_support::test_admin_pool(&pool).await?;
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')")
            .bind(user).bind(init.environment_id).bind(format!("atomic-factor-{user}"))
            .execute(&pool).await?;
        sqlx::query("INSERT INTO aegaeon.end_user_totp_replay_state
            (environment_id,end_user_id,last_accepted_step,consecutive_failures)
            VALUES($1,$2,100,2)")
            .bind(init.environment_id).bind(user).execute(&pool).await?;
        let factor = Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_user_totp_factors
            (environment_id,end_user_id,id,algorithm,envelope_version,wrapping_key_id,encrypted_seed)
            VALUES($1,$2,$3,'SHA256',1,$4,$5)")
            .bind(init.environment_id).bind(user).bind(factor).bind(Uuid::new_v4())
            .bind([0x41u8;64].as_slice()).execute(&pool).await?;
        let now = i64::try_from(crate::web::now_epoch_secs()?)?;
        let account = AccountFactors::new(pool.clone(), init.environment_id, user);
        let recovery = account.request_recovery(now,NonZeroU32::new(3600).unwrap(),
            Quota::Unauthenticated(NonZeroU32::new(2).unwrap()),None).await?;
        account.notification_not_applicable(recovery,now).await?;
        let management = crate::web::test_support::test_management_pool(&pool).await?;
        let registry = Arc::new(RegistryManagementStepUpProvider::new());
        let mut state = test_management_state().with_step_up_provider(registry.clone());
        state.cfg = Arc::new(crate::web::management::ManagementConfig::try_from_env_with_database(&management).await?);
        let namespace=crate::config::RuntimeStateNamespace::from_environment_id(init.environment_id);
        state.sessions=Arc::new(crate::web::management::state::ManagementSessionStore::from_postgres(
            &state.cfg,management.clone(),&namespace)?);
        let (app,cookie) = login_with_management_state(&management,state).await?;
        let sessions:i64=sqlx::query_scalar("SELECT count(*) FROM aegaeon.runtime_management_sessions WHERE administrator_id=$1")
            .bind(init.administrator_id).fetch_one(&admin).await?;
        assert_eq!(sessions,1,"race fixture must contain the actual PostgreSQL management session");
        let f=Fixture{app,pool:pool.clone(),management,admin,registry,cookie,
            team:init.team_id,environment:init.environment_id,administrator:init.administrator_id,
            user,factor,recovery};
        let result=action(&f).await;
        f.management.close().await;
        f.admin.close().await;
        result
    }.await;
    finish(result, cleanup(control, pool, &name).await)
}

impl Fixture {
    fn base(&self) -> String {
        format!(
            "/api/v1/teams/{}/environments/{}",
            self.team, self.environment
        )
    }
    fn revoke(&self) -> Request<Body> {
        http_req(
            Method::POST,
            &format!(
                "{}/users/{}/factors/totp/{}/revoke",
                self.base(),
                self.user,
                self.factor
            ),
            Some(
                serde_json::json!({"expectedSecurityRevision":1,"reason":"Retire a reviewed factor"}),
            ),
            Some(&self.cookie),
            None,
            None,
            None,
            true,
        )
    }
    fn token(
        &self,
        action: LocalAuthManagementAction,
    ) -> Result<String, Box<dyn std::error::Error>> {
        Ok(self
            .registry
            .issue_phishing_resistant_token(
                self.administrator,
                session_id_from_cookie(&self.cookie),
                action,
                self.environment,
                crate::web::now_epoch_secs()?,
                300,
            )?
            .0)
    }
    async fn request_etag(&self) -> Result<String, Box<dyn std::error::Error>> {
        let token = self.token(LocalAuthManagementAction::RecoveryRequestsRead)?;
        let (status, etag, body) = send_json(
            &self.app,
            http_req(
                Method::GET,
                &format!(
                    "{}/recovery-requests/{}",
                    self.base(),
                    self.recovery.request_id
                ),
                None,
                Some(&self.cookie),
                None,
                None,
                Some(&token),
                false,
            ),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body
            .to_string()
            .contains(&self.recovery.session_id.to_string()));
        Ok(etag.ok_or("inspection ETag")?)
    }
    fn permit(&self, etag: &str, token: &str) -> Request<Body> {
        http_req(
            Method::POST,
            &format!(
                "{}/recovery-requests/{}/permit",
                self.base(),
                self.recovery.request_id
            ),
            Some(
                serde_json::json!({"purpose":"totp","permitTtlSeconds":300,"reason":"Independent verification completed"}),
            ),
            Some(&self.cookie),
            None,
            Some(etag),
            Some(token),
            true,
        )
    }
    async fn factor_state(&self) -> Result<(i64, Option<i64>), sqlx::Error> {
        sqlx::query_as(
            "SELECT security_revision,revoked_at FROM aegaeon.end_user_totp_factors WHERE id=$1",
        )
        .bind(self.factor)
        .fetch_one(&self.pool)
        .await
    }
    async fn permit_count(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT count(*) FROM aegaeon.end_user_recovery_permits WHERE request_id=$1",
        )
        .bind(self.recovery.request_id)
        .fetch_one(&self.pool)
        .await
    }
    async fn audit_count(&self, event: &str) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT count(*) FROM aegaeon.audit_events WHERE environment_id=$1 AND event_type=$2",
        )
        .bind(self.environment)
        .bind(event)
        .fetch_one(&self.pool)
        .await
    }
    async fn unchanged_axes(&self) -> ManagementTestResult {
        let replay:(Option<i64>,i32,Option<i64>)=sqlx::query_as("SELECT last_accepted_step,consecutive_failures,locked_until FROM aegaeon.end_user_totp_replay_state WHERE end_user_id=$1")
            .bind(self.user).fetch_one(&self.pool).await?;
        assert_eq!(replay, (Some(100), 2, None));
        let account:(i64,i64)=sqlx::query_as("SELECT organization_identity_revision,organization_reauthentication_after FROM aegaeon.end_users WHERE id=$1")
            .bind(self.user).fetch_one(&self.pool).await?;
        assert_eq!(account, (1, 0));
        Ok(())
    }
}

async fn audit_fault(f: &Fixture, event: &str) -> Result<String, Box<dyn std::error::Error>> {
    let name = format!("atomic_audit_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("ALTER TABLE aegaeon.audit_events ADD CONSTRAINT {name} CHECK (environment_id <> '{}'::uuid OR event_type <> '{event}') NOT VALID",f.environment))
        .execute(&f.admin).await?;
    Ok(name)
}
async fn drop_fault(f: &Fixture, name: &str) -> ManagementTestResult {
    sqlx::query(&format!(
        "ALTER TABLE aegaeon.audit_events DROP CONSTRAINT {name}"
    ))
    .execute(&f.admin)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with primary and separate management roles"]
async fn pg_572_single_factor_management_audit_failure_rolls_back_mutation() -> ManagementTestResult
{
    with_fixture(async |f| {
        let event = "management.endUserFactor.revoked.v1";
        let constraint = audit_fault(f, event).await?;
        let (status, _, body) = send_json(&f.app, f.revoke()).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["errorCode"], "audit_failure");
        assert_eq!(f.factor_state().await?, (1, None));
        assert_eq!(f.audit_count(event).await?, 0);
        f.unchanged_axes().await?;
        drop_fault(f, &constraint).await?;
        let (status, _, body) = send_json(&f.app, f.revoke()).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (revision, revoked) = f.factor_state().await?;
        assert_eq!(revision, 2);
        assert!(revoked.is_some());
        assert_eq!(f.audit_count(event).await?, 1);
        f.unchanged_axes().await
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with primary and separate management roles"]
async fn pg_572_permit_management_audit_failure_rolls_back_permit_and_core_audit(
) -> ManagementTestResult {
    with_fixture(async |f| {
        for table in ["end_user_recovery_requests", "end_user_recovery_permits"] {
            let error = sqlx::query(&format!(
                "SELECT recovery_session_id FROM aegaeon.{table} LIMIT 1"
            ))
            .fetch_optional(&f.management)
            .await
            .unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
        }
        let event = "management.localAuthRecoveryPermit.issued.v1";
        let etag = f.request_etag().await?;
        let constraint = audit_fault(f, event).await?;
        let token = f.token(LocalAuthManagementAction::RecoveryPermitsIssue)?;
        let (status, _, body) = send_json(&f.app, f.permit(&etag, &token)).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["errorCode"], "audit_failure");
        assert_eq!(f.permit_count().await?, 0);
        assert_eq!(
            f.audit_count("auth.local.factorRecovery.approved.v1")
                .await?,
            0
        );
        assert_eq!(f.audit_count(event).await?, 0);
        f.unchanged_axes().await?;
        drop_fault(f, &constraint).await?;
        // An audit failure consumes its step-up proof but not the permit. The
        // same request/ETag is retryable with a new independent proof.
        let token = f.token(LocalAuthManagementAction::RecoveryPermitsIssue)?;
        let (status, _, body) = send_json(&f.app, f.permit(&etag, &token)).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(!body
            .to_string()
            .contains(&f.recovery.session_id.to_string()));
        let approved = body["approvedAtEpochSecs"]
            .as_i64()
            .ok_or("approved time")?;
        assert_eq!(
            body["expiresAtEpochSecs"],
            serde_json::json!(f.recovery.expires_at.min(approved + 300))
        );
        assert_eq!(f.permit_count().await?, 1);
        assert_eq!(
            f.audit_count("auth.local.factorRecovery.approved.v1")
                .await?,
            1
        );
        assert_eq!(f.audit_count(event).await?, 1);
        f.unchanged_axes().await
    })
    .await
}

async fn wait_for_barrier(admin: &PgPool, key: i64) -> ManagementTestResult {
    tokio::time::timeout(Duration::from_secs(4),async {
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND NOT granted AND objsubid=1 AND ((classid::bigint<<32)|objid::bigint)=$1 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))")
                .bind(key).fetch_one(admin).await?;
            if waiting{return Ok::<_,sqlx::Error>(());}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await??;
    Ok(())
}

async fn assert_blocked(f: &Fixture, sql: &str, value: Uuid) -> ManagementTestResult {
    let mut tx = f.admin.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='100ms'")
        .execute(&mut *tx)
        .await?;
    let result = sqlx::query(sql).bind(value).execute(&mut *tx).await;
    tx.rollback().await?;
    assert_eq!(
        result
            .err()
            .and_then(|e| e
                .as_database_error()
                .and_then(|db| db.code())
                .map(|v| v.into_owned()))
            .as_deref(),
        Some("55P03"),
        "authorization mutation must wait for the current commit"
    );
    Ok(())
}

async fn paused_mutation(f: &Fixture, permit: bool) -> ManagementTestResult {
    let event = if permit {
        "management.localAuthRecoveryPermit.issued.v1"
    } else {
        "management.endUserFactor.revoked.v1"
    };
    let name = format!("atomic_pause_{}", Uuid::new_v4().simple());
    let key = i64::from(Uuid::new_v4().as_bytes()[0]) + 572_000;
    let before_factor = f.factor_state().await?;
    let request = if permit {
        let etag = f.request_etag().await?;
        let token = f.token(LocalAuthManagementAction::RecoveryPermitsIssue)?;
        f.permit(&etag, &token)
    } else {
        f.revoke()
    };
    sqlx::raw_sql(&format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $test$ BEGIN IF NEW.environment_id='{}'::uuid AND NEW.event_type='{event}' THEN PERFORM pg_advisory_xact_lock({key}::bigint); END IF; RETURN NEW; END; $test$; CREATE TRIGGER {name} BEFORE INSERT ON aegaeon.audit_events FOR EACH ROW EXECUTE FUNCTION public.{name}()",f.environment))
        .execute(&f.admin).await?;
    let mut held = f.admin.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut *held)
        .await?;
    let operation = send_json(&f.app, request);
    let controls = async {
        let checks: ManagementTestResult = async {
            wait_for_barrier(&f.admin, key).await?;
            assert_eq!(
                f.factor_state().await?,
                before_factor,
                "factor changes must remain uncommitted while audit is paused"
            );
            assert_eq!(f.permit_count().await?, 0);
            assert_eq!(f.audit_count(event).await?, 0);
            assert_blocked(
                f,
                "UPDATE aegaeon.team_memberships SET role='READONLY' WHERE administrator_id=$1",
                f.administrator,
            )
            .await?;
            assert_blocked(
                f,
                "DELETE FROM aegaeon.runtime_management_sessions WHERE administrator_id=$1",
                f.administrator,
            )
            .await?;
            f.unchanged_axes().await
        }
        .await;
        held.rollback().await?;
        checks
    };
    let (operation, controls) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(operation, controls)
    })
    .await?;
    controls?;
    let (status, _, body) = operation?;
    assert_eq!(
        status,
        if permit {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        "{body}"
    );
    assert_eq!(f.audit_count(event).await?, 1);
    sqlx::raw_sql(&format!(
        "DROP TRIGGER {name} ON aegaeon.audit_events; DROP FUNCTION public.{name}()"
    ))
    .execute(&f.admin)
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated PostgreSQL with primary and separate management roles"]
async fn pg_572_management_mutations_hold_role_and_session_through_commit() -> ManagementTestResult
{
    with_fixture(async |f| {
        paused_mutation(f, false).await?;
        paused_mutation(f, true).await?;
        assert_eq!(f.permit_count().await?, 1);
        f.unchanged_axes().await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated PostgreSQL with primary and separate management roles"]
async fn pg_572_policy_patch_rejects_session_revoked_before_commit() -> ManagementTestResult {
    with_fixture(async |f| {
        let version:Uuid=sqlx::query_scalar("SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=$1").bind(f.environment).fetch_one(&f.management).await?;
        let request=http_req(Method::PATCH,&format!("{}/policies",f.base()),Some(serde_json::json!({"baseConfigurationVersionId":version,"requireStateParameter":true,"reason":"Confirm live management session"})),Some(&f.cookie),None,None,None,true);
        let name=format!("policy_session_pause_{}",Uuid::new_v4().simple());
        let key=572_100+i64::from(Uuid::new_v4().as_bytes()[0]);
        sqlx::raw_sql(&format!("CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql AS $test$ BEGIN IF NEW.environment_id='{}'::uuid AND NEW.event_type='POLICIES_PATCHED' THEN PERFORM pg_advisory_xact_lock({key}::bigint); END IF; RETURN NEW; END; $test$; CREATE TRIGGER {name} BEFORE INSERT ON aegaeon.audit_events FOR EACH ROW EXECUTE FUNCTION public.{name}()",f.environment)).execute(&f.admin).await?;
        let mut held=f.admin.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(key).execute(&mut *held).await?;
        let operation=send_json(&f.app,request);
        let revoke=async {
            let checks:ManagementTestResult=async {
                wait_for_barrier(&f.admin,key).await?;
                sqlx::query("DELETE FROM aegaeon.runtime_management_sessions WHERE administrator_id=$1").bind(f.administrator).execute(&f.admin).await?;
                Ok(())
            }.await;
            held.rollback().await?;
            checks
        };
        let (result,revoked)=tokio::time::timeout(Duration::from_secs(10),async {tokio::join!(operation,revoke)}).await?;
        revoked?;
        let (status,_,body)=result?;
        assert_eq!(status,StatusCode::UNAUTHORIZED,"{body}");
        let after:Uuid=sqlx::query_scalar("SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=$1").bind(f.environment).fetch_one(&f.management).await?;
        assert_eq!(after,version);
        assert_eq!(f.audit_count("POLICIES_PATCHED").await?,0);
        sqlx::raw_sql(&format!("DROP TRIGGER {name} ON aegaeon.audit_events; DROP FUNCTION public.{name}()")).execute(&f.admin).await?;
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with CREATEDB"]
async fn pg_572_permit_cannot_outlive_session_during_account_lock_wait() -> ManagementTestResult {
    with_fixture(async |f| {
        let expires = i64::try_from(crate::web::now_epoch_secs()?)? + 5;
        sqlx::query("UPDATE aegaeon.end_user_recovery_requests
            SET issued_at=$1-3600::bigint, recovery_session_expires_at=$1
            WHERE request_id=$2")
            .bind(expires).bind(f.recovery.request_id).execute(&f.admin).await?;
        let etag = f.request_etag().await?;
        let token = f.token(LocalAuthManagementAction::RecoveryPermitsIssue)?;
        let mut tx = f.admin.begin().await?;
        sqlx::query("SELECT id FROM aegaeon.end_users WHERE id=$1 FOR UPDATE")
            .bind(f.user).execute(&mut *tx).await?;
        let wait = async {
            while i64::try_from(crate::web::now_epoch_secs()?)? < expires {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let waited:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')")
                .fetch_one(&f.admin).await?;
            tx.rollback().await?;
            Ok::<_,Box<dyn std::error::Error>>(waited)
        };
        let (issued,waited) = tokio::join!(send_json(&f.app,f.permit(&etag,&token)),wait);
        assert!(waited?);
        let (status,_,body)=issued?;
        assert_eq!(status,StatusCode::NOT_FOUND,"{body}");
        assert_eq!(f.permit_count().await?,0);
        assert_eq!(f.audit_count("management.localAuthRecoveryPermit.issued.v1").await?,0);
        Ok(())
    }).await
}
