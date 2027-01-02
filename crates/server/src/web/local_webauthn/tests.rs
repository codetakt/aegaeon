use super::super::management::local_auth_trust::replica::{
    LocalAuthTrustReplica, LOCAL_AUTH_TRUST_SYNC_INTERVAL_SECS,
};
use super::*;
use crate::web::auth_session::AuthSessionStore;
use crate::web::test_support::{
    seed_oidc_configuration, setup_test_environment, test_app_state, test_pg_pool, TestResult,
};
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::Arc,
};

const PASSKEY: &str = "urn:test:acr:passkey";
mod hardware;
const HARDWARE: &str = "urn:test:acr:hardware";
const DUAL: &str = "urn:test:acr:security-key";
struct Fixture {
    state: AppState,
    pool: sqlx::PgPool,
    id: Uuid,
    subject: String,
    password: String,
    pki: Option<hardware::Pki>,
}
async fn fixture(attested: bool) -> TestResult<Fixture> {
    fixture_with_minimum(attested, true).await
}
async fn fixture_with_minimum(attested: bool, require_two: bool) -> TestResult<Fixture> {
    use crate::policy::local_authentication::{
        LocalAuthenticationPolicy, LocalAuthenticationProfileRule,
    };
    let pool = test_pg_pool()
        .await?
        .ok_or("isolated PostgreSQL required")?;
    let env = setup_test_environment(&pool).await?;
    let mut local = LocalAuthenticationPolicy::default();
    let pwd = "urn:test:acr:password";
    local.profiles.password_only.acr = Some(pwd.into());
    local.profiles.passkey_uv = LocalAuthenticationProfileRule {
        enabled: true,
        acr: Some(PASSKEY.into()),
    };
    local.profiles.password_plus_security_key = LocalAuthenticationProfileRule {
        enabled: true,
        acr: Some(DUAL.into()),
    };
    let totp = "urn:test:acr:totp";
    local.profiles.password_plus_totp = LocalAuthenticationProfileRule {
        enabled: true,
        acr: Some(totp.into()),
    };
    local.passkey.require_minimum_two_authenticators = require_two;
    local.recovery.acknowledge_no_recovery_path = true;
    let mut acrs = vec![pwd.into(), PASSKEY.into(), DUAL.into(), totp.into()];
    let mut keys = WebAuthnCeremonyKeys::fixture_for(&pool).await?;
    let pki = if attested {
        let p = hardware::provision(&pool, env.environment_id).await?;
        local.profiles.attested_hardware_key = LocalAuthenticationProfileRule {
            enabled: true,
            acr: Some(HARDWARE.into()),
        };
        local.hardware.allowed_aaguids = vec![p.model.to_string()];
        keys.qualify(
            p.model,
            aegaeon_crypto::hash::sha256_digest(p.mds.as_bytes()),
        );
        acrs.push(HARDWARE.into());
        Some(p)
    } else {
        None
    };
    let policy = crate::management::types::PolicyDocument {
        local_authentication: Some(local),
        local_password_acr: Some(pwd.into()),
        acr_values_supported: acrs,
        ..Default::default()
    };
    seed_oidc_configuration(&pool, &env, policy.clone(), "native-webauthn").await?;
    crate::web::test_support::seed_local_auth_projection(&pool, env.environment_id, &policy)
        .await?;
    let mut state = test_app_state(pool.clone(), &env).await?;
    state.management.local_auth_runtime_policy = Some(Arc::new(policy.clone()));
    state.management.local_auth_trust_replica =
        Some(Arc::new(LocalAuthTrustReplica::new("webauthn-test")));
    state.device.totp_keys = Some(Arc::new(crate::web::local_totp::TotpKeys::fixture()));
    state.device.webauthn_keys = Some(Arc::new(keys));
    let namespace = crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id);
    state.browser_auth.auth_sessions = Arc::new(AuthSessionStore::from_postgres(
        &policy,
        state.db_pool.clone(),
        &namespace,
    )?);
    state.device.local_login_rate_limiter =
        Arc::new(crate::device_authz::VerificationRateLimiter::from_postgres(
            state.db_pool.clone(),
            &namespace,
            "native-webauthn",
        ));
    state.device.local_auth_csrf_store =
        Arc::new(crate::device_authz::CsrfTokenStore::from_postgres(
            state.db_pool.clone(),
            &namespace,
            "local-auth",
        ));
    let id = Uuid::new_v4();
    let subject = format!("wa-{id}");
    let password = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(id)
    .bind(env.environment_id)
    .bind(&subject)
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash) VALUES($1,$2)")
        .bind(id).bind(local_credentials::hash_password(&password)?).execute(&pool).await?;
    state.validate_subject_namespace().await?;
    Ok(Fixture {
        state,
        pool,
        id,
        subject,
        password,
        pki,
    })
}
#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_bound_pending_consume_once() -> TestResult {
    let f = fixture(false).await?;
    let site = Site::load(&f.state).unwrap();
    let _trust = f.state.local_auth_trust_inputs().await?;
    let mut p = Pending {
        step: Step::Authenticate {
            mode: Mode::Passkey,
            manage: false,
        },
        proof: None,
        started: site.now,
        primary_time: None,
        browser: Uuid::new_v4(),
        challenge: [0; 32],
        csrf: site.csrf().await.unwrap(),
        original: String::new(),
        return_to: None,
        acr: None,
        configuration: site.version,
        trust_revision: None,
    };
    p.issue(&site).await.unwrap();
    let r = p.send(&site, Response::default()).unwrap();
    let mut fields = HeaderMap::new();
    fields.insert(
        header::COOKIE,
        HeaderValue::from_str(
            r.headers()[header::SET_COOKIE]
                .to_str()?
                .split(';')
                .next()
                .unwrap(),
        )?,
    );
    for origin in ["https://other.example", "null", "https://example.com:444"] {
        fields.insert(header::ORIGIN, HeaderValue::from_static(origin));
        assert!(Pending::receive(&site, &fields).is_err());
    }
    fields.insert(header::ORIGIN, HeaderValue::from_str(&site.origin)?);
    fields.insert("sec-fetch-dest", HeaderValue::from_static("iframe"));
    assert!(Pending::receive(&site, &fields).is_err());
    fields.remove("sec-fetch-dest");
    fields.append(header::ORIGIN, HeaderValue::from_str(&site.origin)?);
    assert!(Pending::receive(&site, &fields).is_err());
    fields.insert(header::ORIGIN, HeaderValue::from_str(&site.origin)?);
    let restored = Pending::receive(&site, &fields).unwrap();
    let (one, two) = tokio::join!(p.consume(&site), restored.consume(&site));
    assert_ne!(one.is_ok(), two.is_ok());
    assert!(p.consume(&site).await.is_err());
    let (one, two) = tokio::join!(
        p.validate(&site, &p.csrf),
        restored.validate(&site, &p.csrf)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    p.issue(&site).await.unwrap();
    let r = p.send(&site, Response::default()).unwrap();
    fields.insert(
        header::COOKIE,
        HeaderValue::from_str(
            r.headers()[header::SET_COOKIE]
                .to_str()?
                .split(';')
                .next()
                .unwrap(),
        )?,
    );
    let failures = async || {
        sqlx::query_scalar::<_,i64>("SELECT count(*) FROM aegaeon.audit_events WHERE environment_id=$1 AND outcome='failure' AND event_type='auth.local.webauthn.failed.v1'")
        .bind(f.state.environment_id).fetch_one(&f.pool).await
    };
    let before = failures().await?;
    let empty = || Request::new(axum::body::Body::empty());
    let mut disabled = f.state.clone();
    disabled.device.webauthn_keys = None;
    let mut missing = fields.clone();
    missing.remove(header::COOKIE);
    let mut wrong = fields.clone();
    wrong.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://other.example"),
    );
    for (state, headers) in [
        (&disabled, &fields),
        (&f.state, &missing),
        (&f.state, &wrong),
    ] {
        let response = super::finish(State(state.clone()), headers.clone(), empty()).await;
        assert!(response.status().is_client_error());
    }
    assert_eq!(failures().await?, before);
    for _ in 0..2 {
        let response = super::finish(State(f.state.clone()), fields.clone(), empty()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(failures().await?, before + 1);
    }
    assert!(p.consume(&site).await.is_err());
    let factor = Uuid::new_v4();
    for (error, suffix) in [
        (
            Error::Factor(FactorError::SuspectedClone),
            "suspected_clone",
        ),
        (Error::Factor(FactorError::Exhausted), "counter_exhausted"),
    ] {
        super::audit_failure(&f.state, &fields, &error, Some((f.id, factor)))
            .await
            .unwrap();
        let recorded:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM aegaeon.audit_events WHERE environment_id=$1 AND event_type=$2 AND outcome='failure' AND severity='warn' AND target_type='end_user' AND target_id=$3 AND data->>'factor_id'=$4)")
            .bind(f.state.environment_id).bind(format!("auth.local.webauthn.{suffix}.v1")).bind(f.id.to_string()).bind(factor.to_string()).fetch_one(&f.pool).await?;
        assert!(recorded);
    }
    f.pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_browser_ceremonies() -> TestResult {
    let f = fixture(true).await?;
    let pki = f.pki.as_ref().ok_or("test PKI")?;
    f.state
        .local_auth_trust_inputs()
        .await?
        .with_verified_hardware_trust(|s, _| {
            assert_eq!(
                s.digest(),
                aegaeon_crypto::hash::sha256_digest(pki.mds.as_bytes())
            );
        })?;
    let (ids, floors) = browser_journey(&f).await?;
    assert_eq!(floors.len(), 3);
    validate_hardware_journey(&f, pki, &ids, &floors).await?;
    f.pool.close().await;
    Ok(())
}

async fn browser_journey(f: &Fixture) -> TestResult<(Vec<String>, Vec<u64>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let service = crate::web::router::build_router(f.state.clone())
        .into_make_service_with_connect_info::<SocketAddr>();
    let server = tokio::spawn(async move { axum::serve(listener, service).await });
    let request_tag = Uuid::new_v4().to_string();
    let input = serde_json::to_vec(&serde_json::json!({
        "requestTag":request_tag,"pki":f.pki,"port":port,"origin":f.state.issuer.as_str(),"subject":f.subject,"password":f.password
    }))?;
    let mut browser = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let mut child = Command::new("node")
            .arg(
                if std::path::Path::new("crates/server/src/web/local_webauthn/browser.mjs")
                    .is_file()
                {
                    "crates/server/src/web/local_webauthn/browser.mjs"
                } else {
                    "src/web/local_webauthn/browser.mjs"
                },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&input)?;
        child.wait_with_output()
    });
    // The bare test router has no runtime monitor. The batch leaf expires
    // after 35 seconds, beyond the trust cache lease. Keep revalidating the
    // actual bundle at the production cadence while Chromium waits.
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(
        LOCAL_AUTH_TRUST_SYNC_INTERVAL_SECS / 2,
    ));
    timer.tick().await;
    let mut sync = Ok(());
    let output = loop {
        tokio::select! {
            result = &mut browser => break result,
            _ = timer.tick(), if sync.is_ok() => {
                sync = f.state.refresh_local_auth_trust().await;
            }
        }
    };
    server.abort();
    let _ = server.await;
    sync?;
    let output = output??;
    assert!(
        output.status.success(),
        "Chromium WebAuthn acceptance failed"
    );
    let requests_ok: bool = sqlx::query_scalar(
        "SELECT bool_and(CASE WHEN event_type='auth.local.webauthn.registered.v1'
           THEN request_id=data->>'factor_id' ELSE request_id=$2 END)
         FROM aegaeon.audit_events WHERE environment_id=$1 AND event_type IN
         ('auth.local.webauthn.registered.v1','auth.local.webauthn.verified.v1','auth.local.webauthn.revoked.v1')",
    ).bind(f.state.environment_id).bind(request_tag).fetch_one(&f.pool).await?;
    assert!(requests_ok);
    Ok(serde_json::from_slice(&output.stdout)?)
}

async fn validate_hardware_journey(
    f: &Fixture,
    pki: &hardware::Pki,
    ids: &[String],
    floors: &[u64],
) -> TestResult {
    assert_eq!(ids.len(), 4);
    let store = &f.state.browser_auth.auth_sessions;
    let session = store
        .try_get_async(ids[0].clone())
        .await?
        .ok_or("passkey session was lost")?;
    assert!(session.auth_time_epoch_secs >= floors[0]);
    assert!(session.created_at_epoch_secs >= session.auth_time_epoch_secs);
    assert_eq!(session.acr.as_deref(), Some(PASSKEY));
    assert_eq!(session.amr, Some(vec!["user".into()]));
    let proof = session.local_authentication.ok_or("passkey proof")?;
    assert_eq!(proof.achieved_profile(), Profile::PasskeyUv);
    assert!(proof.password_factor().is_none());
    assert!(store.try_get_async(ids[1].clone()).await?.is_none());
    let rows:(i64,i64)=sqlx::query_as("SELECT count(*) FILTER (WHERE revoked_at IS NULL),count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM aegaeon.end_user_webauthn_credentials WHERE end_user_id=$1").bind(f.id).fetch_one(&f.pool).await?;
    assert_eq!(rows, (2, 1));
    for (index, methods) in [(2, ["hwk", "user", "mfa"]), (3, ["pwd", "hwk", "mfa"])] {
        let session = store
            .try_get_async(ids[index].clone())
            .await?
            .ok_or("missing hardware session")?;
        assert!(session.auth_time_epoch_secs >= floors[index - 1]);
        assert!(session.created_at_epoch_secs >= session.auth_time_epoch_secs);
        assert_eq!(session.acr.as_deref(), Some(HARDWARE));
        assert_eq!(session.amr, Some(methods.map(String::from).to_vec()));
        let authority = session
            .local_authentication
            .ok_or("missing hardware proof")?;
        assert_eq!(authority.achieved_profile(), Profile::AttestedHardwareKey);
        assert_eq!(authority.password_factor().is_some(), index == 3);
        assert!(i64::try_from(session.auth_time_epoch_secs)? > pki.not_after);
        if index == 2 {
            review::check_management_proof(
                f,
                authority,
                i64::try_from(session.auth_time_epoch_secs)?,
            )
            .await?;
        }
    }
    let events:Vec<String>=sqlx::query_scalar("SELECT event_type FROM aegaeon.audit_events WHERE environment_id=$1 AND event_type LIKE 'auth.local.webauthn.%'").bind(f.state.environment_id).fetch_all(&f.pool).await?;
    for e in ["registered", "verified", "revoked"] {
        assert!(events.contains(&format!("auth.local.webauthn.{e}.v1")));
    }
    Ok(())
}

#[test]
fn passwordless_amr_needs_registration_and_assertion_uv() {
    use aegaeon_pure::local_auth::{
        flags::BackupState,
        policy::{AmrValue, PasskeyPolicy},
    };
    let policy = PasskeyPolicy {
        multifactor_eligible: true,
        disallow_backup_eligible: false,
    };
    let mut verified = crate::local_auth_verifier::State {
        user_verified: true,
        counter: 1,
        backup: BackupState {
            eligible: false,
            backed_up: false,
        },
    };
    for mode in [Mode::Passkey, Mode::Hardware] {
        assert!(store::verified_amr(mode, policy, false, verified).is_err());
        assert!(store::verified_amr(mode, policy, true, verified)
            .unwrap()
            .contains(&AmrValue::Mfa));
        verified.user_verified = false;
        assert!(store::verified_amr(mode, policy, true, verified).is_err());
        verified.user_verified = true;
    }
    verified.user_verified = false;
    assert!(store::verified_amr(Mode::SecurityKey, policy, false, verified).is_ok());
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_retirement_keeps_a_policy_eligible_route() -> TestResult {
    let f = fixture_with_minimum(false, false).await?;
    let mut site = Site::load(&f.state).unwrap();
    let inputs = f.state.local_auth_trust_inputs().await?;
    let env = f.state.environment_id;
    let other = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(other)
    .bind(env)
    .bind(other.to_string())
    .execute(&f.pool)
    .await?;
    for user in [other, f.id] {
        let acct = AccountFactors::new(f.pool.clone(), env, user);
        acct.webauthn_handle().await?;
        let id:Uuid=sqlx::query_scalar("INSERT INTO aegaeon.end_user_webauthn_credentials
            (environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,backup_eligible,
             backup_state,aaguid,rp_id_hash,requested_conveyance,registered_at)
             VALUES($1,$2,$3,-7,$3,0,false,false,$3,$4,'none',$5) RETURNING id")
             .bind(env).bind(user).bind(user.as_bytes().as_slice()).bind(site.rp_hash().as_slice()).bind(site.now)
             .fetch_one(&f.pool).await?;
        site.policy.minimum_profile = if user == other {
            None
        } else {
            Some(Profile::PasswordPlusSecurityKey)
        };
        let attempt = acct
            .write(async |db| {
                store::retire(
                    db,
                    &site,
                    &acct,
                    id,
                    Some(&inputs),
                    &Uuid::new_v4().to_string(),
                )
                .await
            })
            .await;
        assert!(
            matches!(attempt, Err(FactorError::RetirementDenied)),
            "{attempt:?}"
        );
        let live: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NULL FROM aegaeon.end_user_webauthn_credentials WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&f.pool)
        .await?;
        assert!(live);
        if user == f.id {
            // The selected runtime still permits a password. Tightening only
            // the persisted policy must nevertheless roll retirement back.
            site.policy.minimum_profile = None;
            sqlx::query("UPDATE aegaeon.environment_policies SET local_authentication =
                jsonb_set(local_authentication,'{minimumProfile}',to_jsonb('passwordPlusSecurityKey'::text))
                WHERE environment_id=$1")
                .bind(env).execute(&f.pool).await?;
            assert_eq!(
                acct.write(async |db| store::retire(
                    db,
                    &site,
                    &acct,
                    id,
                    Some(&inputs),
                    &Uuid::new_v4().to_string()
                )
                .await)
                    .await,
                Err(FactorError::RetirementDenied)
            );
            sqlx::query(
                "UPDATE aegaeon.environment_policies SET local_authentication =
                local_authentication - 'minimumProfile' WHERE environment_id=$1",
            )
            .bind(env)
            .execute(&f.pool)
            .await?;
            acct.write(async |db| {
                store::retire(
                    db,
                    &site,
                    &acct,
                    id,
                    Some(&inputs),
                    &Uuid::new_v4().to_string(),
                )
                .await
            })
            .await?;
        }
    }
    f.pool.close().await;
    Ok(())
}

mod retention;
mod review;

pub(in crate::web) async fn insert_test_key(
    pool: &sqlx::PgPool,
    acct: &AccountFactors,
    rp_hash: [u8; 32],
    direct: bool,
    registered: i64,
) -> TestResult<Uuid> {
    // COSE ES256 with the standard P-256 generator as the public point.
    Ok(sqlx::query_scalar(
        "INSERT INTO aegaeon.end_user_webauthn_credentials
        (environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,
         backup_eligible,backup_state,aaguid,rp_id_hash,requested_conveyance,x5c,registered_at)
        VALUES ($1,$2,$3,-7,decode('a5010203262001215820' ||
            '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296' ||
            '2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5','hex'),
            0,false,false,$3,$4,CASE WHEN $5 THEN 'direct' ELSE 'none' END,
            CASE WHEN $5 THEN ARRAY[$3::bytea] END, $6) RETURNING id",
    )
    .bind(acct.environment)
    .bind(acct.user)
    .bind(Uuid::new_v4().as_bytes().as_slice())
    .bind(rp_hash.as_slice())
    .bind(direct)
    .bind(registered)
    .fetch_one(pool)
    .await?)
}
