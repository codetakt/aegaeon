use super::super::{postgres::PostgresAuthSessions, redis_state::StoredAuthSession, *};
use super::local_authority::publish;
use crate::authcode::{
    store::{PostgresGrantDatabase, TokenStore},
    types::{
        AccessToken, AuthorizationCode, AuthorizationCodeInput, BearerTokenMeta,
        BearerTokenMetaInput, RefreshToken, RefreshTokenInput,
    },
    AuthCodeStore,
};
use crate::local_credentials::{
    authenticate_local_user, hash_password, issue_recovery_token, redeem_recovery_token,
    LocalCredentialAuthority, LocalFactorKind, RecoveryTokenPurpose, VerifiedLocalFactor,
};
use crate::remembered_consent::{
    self, Authority as ConsentAuthority, Ceiling, Decision, Grant, OriginBinding, OriginKind,
};
use crate::web::test_support::{setup_test_environment, test_pg_pool, TestEnvironment, TestResult};
use aegaeon_pure::local_auth::{
    mds::Aaguid,
    policy::{AmrValue, LocalAuthPolicy, LocalAuthProfile},
};
use sqlx::{Connection, PgPool, Row};
use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const AAGUID_HW: Aaguid = [0x42; 16];
const AAGUID_PASSKEY: Aaguid = [0x24; 16];

fn all_profiles_policy() -> LocalAuthPolicy {
    let mut policy = LocalAuthPolicy::default();
    policy.password_only.enabled = true;
    policy.password_only.acr = Some("urn:test:acr:pwd".to_owned());
    policy.password_plus_totp.enabled = true;
    policy.password_plus_totp.acr = Some("urn:test:acr:totp".to_owned());
    policy.password_plus_security_key.enabled = true;
    policy.password_plus_security_key.acr = Some("urn:test:acr:seckey".to_owned());
    policy.passkey_uv.enabled = true;
    policy.passkey_uv.acr = Some("urn:test:acr:passkey".to_owned());
    policy.passkey.multifactor_eligible = true;
    policy.attested_hardware_key.enabled = true;
    policy.attested_hardware_key.acr = Some("urn:test:acr:hwk".to_owned());
    policy.hardware.allowed_aaguids.insert(AAGUID_HW);
    policy
}

#[test]
fn strict_stored_session_rejects_unbound_local_origin_and_amr_mismatch() {
    let now = 1_700_000_000;
    let unbound = AuthSession {
        origin: Some(AuthenticationOrigin::Local),
        user_id: "strict-subject".to_owned(),
        created_at_epoch_secs: now,
        auth_time_epoch_secs: now,
        expires_at_epoch_secs: now + 300,
        acr: Some("urn:test:acr:pwd".to_owned()),
        amr: None,
        claim_release_policy: None,
        upstream_logout: None,
        upstream_owner: None,
        original_authentication: None,
        local_authentication: None,
    };
    let stored_unbound = StoredAuthSession::from_session(&unbound);
    assert!(stored_unbound.to_session_strict().is_none());

    let local = LocalCredentialAuthority::new_v2(
        "https://issuer.example.test".to_owned(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        "strict-subject".to_owned(),
        1,
        LocalAuthProfile::PasskeyUv,
        vec![AmrValue::User, AmrValue::Mfa],
        vec![VerifiedLocalFactor {
            kind: LocalFactorKind::WebAuthn,
            factor_id: Uuid::new_v4(),
            security_revision: 1,
        }],
    )
    .unwrap();
    let mut forged_amr = unbound;
    forged_amr.local_authentication = Some(local);
    forged_amr.amr = Some(vec!["hwk".to_owned(), "user".to_owned(), "mfa".to_owned()]);
    let stored_forged = StoredAuthSession::from_session(&forged_amr);
    assert!(stored_forged.to_session_strict().is_none());
}

struct EnrolledFactors {
    user: Uuid,
    subject: String,
    pw_id: Uuid,
    passkey_k1: Uuid,
    hw_k2: Uuid,
    totp_t1: Uuid,
}

async fn enroll_initial_factors(
    pool: &PgPool,
    env: &TestEnvironment,
) -> TestResult<EnrolledFactors> {
    let user = Uuid::new_v4();
    let subject = format!("two-axis-{user}");
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env.environment_id)
    .bind(&subject)
    .execute(pool)
    .await?;

    let password = Zeroizing::new("Initial-Password-580!".to_owned());
    let pw_hash = Zeroizing::new(hash_password(&password)?);
    let pw_id: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status)
         VALUES($1,$2,'ACTIVE') RETURNING id",
    )
    .bind(user)
    .bind(pw_hash.as_str())
    .fetch_one(pool)
    .await?;

    sqlx::query(
        "INSERT INTO aegaeon.end_user_webauthn_handles(environment_id,end_user_id,user_handle)
         VALUES($1,$2,$3)",
    )
    .bind(env.environment_id)
    .bind(user)
    .bind([0x11_u8; 32].as_slice())
    .execute(pool)
    .await?;

    let passkey_k1 = insert_webauthn(
        pool,
        env.environment_id,
        user,
        b"cred-k1",
        true,
        false,
        AAGUID_PASSKEY,
    )
    .await?;
    let hw_k2 = insert_webauthn(
        pool,
        env.environment_id,
        user,
        b"cred-k2",
        false,
        true,
        AAGUID_HW,
    )
    .await?;

    sqlx::query(
        "INSERT INTO aegaeon.end_user_totp_replay_state(environment_id,end_user_id) VALUES($1,$2)",
    )
    .bind(env.environment_id)
    .bind(user)
    .execute(pool)
    .await?;

    let totp_t1 = insert_totp(pool, env.environment_id, user, "SHA256").await?;
    Ok(EnrolledFactors {
        user,
        subject,
        pw_id,
        passkey_k1,
        hw_k2,
        totp_t1,
    })
}

async fn insert_webauthn(
    pool: &PgPool,
    environment_id: Uuid,
    user: Uuid,
    cred_bytes: &[u8],
    backup_eligible: bool,
    attested_direct: bool,
    aaguid: Aaguid,
) -> TestResult<Uuid> {
    let x5c: Option<Vec<Vec<u8>>> = attested_direct.then(|| vec![vec![0x30, 0x82, 0x01, 0x01]]);
    let conveyance = if attested_direct { "direct" } else { "none" };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.end_user_webauthn_credentials(
             environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,
             backup_eligible,backup_state,aaguid,rp_id_hash,x5c,requested_conveyance,registered_at
         ) VALUES($1,$2,$3,-7,$4,0,$5,false,$6,$7,$8,$9,1700000000) RETURNING id",
    )
    .bind(environment_id)
    .bind(user)
    .bind(cred_bytes)
    .bind([0x55_u8; 65].as_slice())
    .bind(backup_eligible)
    .bind(aaguid.as_slice())
    .bind([0x99_u8; 32].as_slice())
    .bind(x5c)
    .bind(conveyance)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

async fn insert_totp(
    pool: &PgPool,
    environment_id: Uuid,
    user: Uuid,
    algorithm: &str,
) -> TestResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO aegaeon.end_user_totp_factors(
             environment_id,end_user_id,id,algorithm,envelope_version,wrapping_key_id,encrypted_seed
         ) VALUES($1,$2,$3,$4,1,$5,$6)",
    )
    .bind(environment_id)
    .bind(user)
    .bind(id)
    .bind(algorithm)
    .bind(Uuid::new_v4())
    .bind([0xAA_u8; 64].as_slice())
    .execute(pool)
    .await?;
    Ok(id)
}

struct GrantArtifacts {
    pg_sid: String,
    mem_sid: String,
    redis_sid: Option<String>,
    code: String,
    access_token: String,
    refresh_token: String,
    consent_id: Uuid,
    consent_authority: ConsentAuthority,
}

#[expect(
    clippy::too_many_arguments,
    reason = "test publication bundle across all stores"
)]
async fn publish_all_surfaces(
    pool: &PgPool,
    pg_sessions: &AuthSessionStore,
    mem_sessions: &AuthSessionStore,
    redis_sessions: Option<&AuthSessionStore>,
    codes: &AuthCodeStore,
    tokens: &TokenStore,
    subject: &str,
    env_id: Uuid,
    user_id: Uuid,
    authority: &LocalCredentialAuthority,
) -> TestResult<GrantArtifacts> {
    let pg_sid = publish(pg_sessions, subject, authority.clone()).await?;
    let mem_sid = publish(mem_sessions, subject, authority.clone()).await?;
    let redis_sid = match redis_sessions {
        Some(rs) => Some(publish(rs, subject, authority.clone()).await?),
        None => None,
    };

    let mut code_input =
        AuthorizationCodeInput::new("two-axis-client".into(), subject.into(), None);
    code_input.local_authentication = Some(authority.clone());
    code_input.auth_time_epoch_secs = 1_700_000_000;
    let code_obj = AuthorizationCode::new(code_input);
    let code = codes.store_code_async(code_obj).await?;

    let now = SystemTime::now();
    let access = AccessToken::new(
        "two-axis-client".into(),
        subject.into(),
        Some("openid offline_access".into()),
        300,
    );
    let mut refresh_input = RefreshTokenInput::new("two-axis-client".into(), subject.into());
    refresh_input.scope = Some("openid offline_access".into());
    refresh_input.auth_time_epoch_secs = 1_700_000_000;
    let mut refresh = RefreshToken::with_ttl(refresh_input, 900);
    refresh.local_authentication = Some(authority.clone());
    refresh.amr = Some(authority.amr_strings());
    let mut meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id: access.token.clone(),
        client_id: "two-axis-client".into(),
        user_id: subject.into(),
        granted_scopes: vec!["openid".into(), "offline_access".into()],
        audience: "two-axis-client".into(),
        sender_binding: None,
        authorization_details: None,
        auth_time_epoch_secs: Some(1_700_000_000),
        acr: None,
        issued_at: now,
        expires_at: now + Duration::from_secs(300),
        refresh_parent: Some(refresh.token.clone()),
    });
    meta.local_authentication = Some(authority.clone());
    meta.amr = Some(authority.amr_strings());
    let (access_token, refresh_opt) = tokens
        .store_issued_grant_async(access, Some(refresh), meta)
        .await?;
    let refresh_token = refresh_opt.ok_or("missing refresh token")?;

    let client_reg: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.clients(
             environment_id,configuration_version_id,client_identifier,name,client_type,
             redirect_uris,allowed_grant_types,allowed_scopes,token_endpoint_authentication_method,
             status,dpop_bound_access_tokens
         ) SELECT id,active_configuration_version_id,$2,'TwoAxis','CONFIDENTIAL',
                  ARRAY['https://client.example/cb'],ARRAY['authorization_code','refresh_token'],
                  ARRAY['openid','offline_access'],'private_key_jwt','ACTIVE',true
           FROM aegaeon.environments WHERE id=$1 RETURNING id",
    )
    .bind(env_id)
    .bind(format!("client-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await?;

    let consent_authority = ConsentAuthority {
        environment_id: env_id,
        end_user_id: user_id,
        identity_revision: authority.identity_revision(),
        client_registration_id: client_reg,
        client_revision: 1,
        profile_revision: 1,
        policy_id: Uuid::new_v4(),
        policy_revision: 1,
        token_resource: format!("https://resource.example/{}", Uuid::new_v4()),
        grant: Grant::OidcOffline,
    };
    let ceiling = Ceiling {
        scopes: BTreeSet::from(["openid".to_owned(), "offline_access".to_owned()]),
        privileges: BTreeSet::new(),
    };
    let mut tx = pool.begin().await?;
    let Decision::Remembered(consent_id) = remembered_consent::remember_with_origin(
        &mut tx,
        &consent_authority,
        &OriginBinding::Local(
            authority.clone(),
            all_profiles_policy()
                .evaluate_achieved_acr(authority.achieved_profile(), None)
                .map_err(|_| "fixture ACR")?
                .map(str::to_owned),
        ),
        &ceiling,
        3600,
    )
    .await?
    else {
        return Err("remember_with_origin refused".into());
    };
    tx.commit().await?;

    Ok(GrantArtifacts {
        pg_sid,
        mem_sid,
        redis_sid,
        code,
        access_token,
        refresh_token,
        consent_id,
        consent_authority,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "test liveness oracle across all stores"
)]
async fn assert_surface_liveness(
    pool: &PgPool,
    pg_sessions: &AuthSessionStore,
    mem_sessions: &AuthSessionStore,
    redis_sessions: Option<&AuthSessionStore>,
    codes: &AuthCodeStore,
    tokens: &TokenStore,
    policy: &LocalAuthPolicy,
    subject: &str,
    art: &GrantArtifacts,
    expected_live: bool,
) -> TestResult {
    assert_eq!(
        pg_sessions
            .try_get_async(art.pg_sid.clone())
            .await?
            .is_some(),
        expected_live,
        "pg session liveness mismatch"
    );
    // In-memory and Redis stores retain raw bytes until live `/authorize` recheck.
    let mem_loaded = mem_sessions
        .try_get_async(art.mem_sid.clone())
        .await?
        .ok_or("in-memory session missing")?;
    let mut conn = pool.acquire().await?;
    let mem_live = mem_loaded
        .local_authentication
        .as_ref()
        .ok_or("mem local_authentication missing")?
        .current_under_policy_on(&mut conn, subject, Some(policy), None, false)
        .await?;
    assert_eq!(mem_live, expected_live, "in-memory live recheck mismatch");
    if let (Some(rs), Some(ref rsid)) = (redis_sessions, &art.redis_sid) {
        let redis_loaded = rs
            .try_get_async(rsid.clone())
            .await?
            .ok_or("redis session missing")?;
        let redis_live = redis_loaded
            .local_authentication
            .as_ref()
            .ok_or("redis local_authentication missing")?
            .current_under_policy_on(&mut conn, subject, Some(policy), None, false)
            .await?;
        assert_eq!(redis_live, expected_live, "redis live recheck mismatch");
    }
    drop(conn);

    assert_eq!(
        codes.try_get_code_async(art.code.clone()).await?.is_some(),
        expected_live,
        "auth code liveness mismatch"
    );
    assert_eq!(
        tokens
            .try_verify_access_token_async(art.access_token.clone())
            .await?
            .is_some(),
        expected_live,
        "access token liveness mismatch"
    );
    assert_eq!(
        tokens
            .try_get_refresh_token_async(art.refresh_token.clone())
            .await?
            .is_some(),
        expected_live,
        "refresh token liveness mismatch"
    );

    let ceiling = Ceiling {
        scopes: BTreeSet::from(["openid".to_owned(), "offline_access".to_owned()]),
        privileges: BTreeSet::new(),
    };
    let mut tx = pool.begin().await?;
    let locked = remembered_consent::lock_live_for_origin_with_policy(
        &mut tx,
        &art.consent_authority,
        Some(OriginKind::Local),
        Some(art.consent_id),
        &ceiling,
        Some(policy),
    )
    .await?;
    assert_eq!(
        locked.is_some(),
        expected_live,
        "remembered consent lock_live mismatch"
    );
    let got = remembered_consent::get_with_policy(
        &mut tx,
        art.consent_authority.environment_id,
        art.consent_authority.end_user_id,
        art.consent_id,
        Some(policy),
    )
    .await?;
    assert_eq!(
        got.is_some(),
        expected_live,
        "remembered consent overview get mismatch"
    );
    tx.commit().await?;
    Ok(())
}

async fn assert_password_reset_refused(
    pool: &PgPool,
    env: &TestEnvironment,
    user: Uuid,
    raw_token: &str,
    expected_pw_rows: i64,
    label: &str,
) -> TestResult {
    let mut tx = pool.begin().await?;
    assert!(
        issue_recovery_token(
            &mut tx,
            user,
            RecoveryTokenPurpose::PasswordReset,
            900,
            None,
            None,
        )
        .await
        .is_err(),
        "{label}: PasswordReset token issuance must be refused"
    );
    tx.rollback().await?;

    let unique_token = format!("{raw_token}-{}", Uuid::new_v4());
    let raw_token = unique_token.as_str();
    let token_hash = crate::local_credentials::hash_one_time_token(raw_token);
    sqlx::query(
        "UPDATE aegaeon.end_user_recovery_tokens
         SET revoked_at=now()
         WHERE end_user_id=$1
           AND purpose='password_reset'
           AND redeemed_at IS NULL
           AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_user_recovery_tokens(end_user_id,token_hash,purpose,expires_at)
         VALUES($1,$2,'password_reset',now() + interval '15 minutes')",
    )
    .bind(user)
    .bind(token_hash)
    .execute(pool)
    .await?;

    assert!(
        !crate::local_credentials::recovery_token_is_eligible(
            pool,
            &env.issuer_url,
            raw_token,
            RecoveryTokenPurpose::PasswordReset,
        )
        .await?,
        "{label}: recovery_token_is_eligible must return false"
    );

    let attempted_hash = hash_password(&Uuid::new_v4().to_string())?;
    let redeemed = redeem_recovery_token(
        pool,
        &env.issuer_url,
        raw_token,
        RecoveryTokenPurpose::PasswordReset,
        &attempted_hash,
        label,
    )
    .await?;
    assert!(
        redeemed.is_none(),
        "{label}: PasswordReset redemption must fail closed"
    );
    let pw_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        pw_count, expected_pw_rows,
        "{label}: password row count changed"
    );
    let active_pw_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1 AND status='ACTIVE'",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        active_pw_count, 0,
        "{label}: unexpected ACTIVE password row"
    );
    Ok(())
}

async fn check_passkey_only_password_reset_refusal(
    pool: &PgPool,
    env: &TestEnvironment,
) -> TestResult {
    let user = Uuid::new_v4();
    let subject = format!("passkey-only-{user}");
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env.environment_id)
    .bind(&subject)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_user_webauthn_handles(environment_id,end_user_id,user_handle)
         VALUES($1,$2,$3)",
    )
    .bind(env.environment_id)
    .bind(user)
    .bind([0x77_u8; 32].as_slice())
    .execute(pool)
    .await?;
    let wa_cred = insert_webauthn(
        pool,
        env.environment_id,
        user,
        b"passkey-only-cred",
        true,
        false,
        AAGUID_PASSKEY,
    )
    .await?;

    // (1) No password + unrevoked WebAuthn -> refused.
    assert_password_reset_refused(
        pool,
        env,
        user,
        "preexisting-reset-token-active-webauthn",
        0,
        "no-password-active-webauthn",
    )
    .await?;

    // (2) No password + ALL WebAuthn credentials revoked (and even deleted) -> STILL refused!
    sqlx::query(
        "UPDATE aegaeon.end_user_webauthn_credentials
         SET revoked_at=registered_at+10, security_revision=security_revision+1
         WHERE id=$1",
    )
    .bind(wa_cred)
    .execute(pool)
    .await?;
    assert_password_reset_refused(
        pool,
        env,
        user,
        "preexisting-reset-token-all-webauthn-revoked",
        0,
        "no-password-all-webauthn-revoked",
    )
    .await?;

    // Direct DELETE of WebAuthn rows and direct INSERT into end_user_retired_factor_ids
    // must both be refused (`42501`) for the least-privilege runtime role.
    let del_wa = sqlx::query("DELETE FROM aegaeon.end_user_webauthn_credentials WHERE id=$1")
        .bind(wa_cred)
        .execute(pool)
        .await;
    assert!(
        matches!(del_wa, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
        "runtime_role must not have DELETE on end_user_webauthn_credentials: {del_wa:?}"
    );
    let forge_retired = sqlx::query(
        "INSERT INTO aegaeon.end_user_retired_factor_ids(factor_id,factor_kind,end_user_id)
         VALUES($1,'webauthn',$2)",
    )
    .bind(Uuid::new_v4())
    .bind(user)
    .execute(pool)
    .await;
    assert!(
        matches!(forge_retired, Err(sqlx::Error::Database(ref e)) if e.code().as_deref() == Some("42501")),
        "runtime_role must not have INSERT on end_user_retired_factor_ids: {forge_retired:?}"
    );

    // Zero-factor ACTIVE account (e.g., federated JIT or post-cascade account without
    // any password or WebAuthn rows) must ALSO refuse PasswordReset.
    let zero_factor_user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(zero_factor_user)
    .bind(env.environment_id)
    .bind(format!("zero-factor-{zero_factor_user}"))
    .execute(pool)
    .await?;
    assert_password_reset_refused(
        pool,
        env,
        zero_factor_user,
        "preexisting-reset-token-zero-factors",
        0,
        "no-password-zero-factors",
    )
    .await?;

    // (3) Password row exists and is ACTIVE -> issuance + redemption succeed, rotating id,
    //     and once operator-revoked (`REVOKED`), issuance and pre-issued redemption BOTH refuse!
    let initial_hash = hash_password(&Uuid::new_v4().to_string())?;
    let orig_pw_id: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status)
         VALUES($1,$2,'ACTIVE') RETURNING id",
    )
    .bind(user)
    .bind(&initial_hash)
    .fetch_one(pool)
    .await?;

    let mut tx = pool.begin().await?;
    let valid_issued = issue_recovery_token(
        &mut tx,
        user,
        RecoveryTokenPurpose::PasswordReset,
        900,
        None,
        None,
    )
    .await?;
    tx.commit().await?;
    assert!(
        crate::local_credentials::recovery_token_is_eligible(
            pool,
            &env.issuer_url,
            &valid_issued.token,
            RecoveryTokenPurpose::PasswordReset,
        )
        .await?
    );
    let replacement_hash = hash_password(&Uuid::new_v4().to_string())?;
    let ok_redeemed = redeem_recovery_token(
        pool,
        &env.issuer_url,
        &valid_issued.token,
        RecoveryTokenPurpose::PasswordReset,
        &replacement_hash,
        "active-password-reset-ok",
    )
    .await?;
    assert!(ok_redeemed.is_some());
    let rotated_pw_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1 AND status='ACTIVE'",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_ne!(orig_pw_id, rotated_pw_id);

    // Issue a token while ACTIVE, then operator-revoke the password before redemption:
    // both new issuance and redemption of that pre-revocation token MUST fail closed!
    let mut tx = pool.begin().await?;
    let pre_revoke_token = issue_recovery_token(
        &mut tx,
        user,
        RecoveryTokenPurpose::PasswordReset,
        900,
        None,
        None,
    )
    .await?;
    crate::local_credentials::revoke_password_credential(&mut tx, user, None).await?;
    tx.commit().await?;

    assert!(
        !crate::local_credentials::recovery_token_is_eligible(
            pool,
            &env.issuer_url,
            &pre_revoke_token.token,
            RecoveryTokenPurpose::PasswordReset,
        )
        .await?
    );
    assert!(redeem_recovery_token(
        pool,
        &env.issuer_url,
        &pre_revoke_token.token,
        RecoveryTokenPurpose::PasswordReset,
        &initial_hash,
        "pre-revoke-token-must-fail",
    )
    .await?
    .is_none());
    assert_password_reset_refused(
        pool,
        env,
        user,
        "post-revoke-reset-token",
        1,
        "revoked-password-credential",
    )
    .await?;
    let (still_id, still_status, still_hash): (Uuid, String, String) = sqlx::query_as(
        "SELECT id, status::text, password_hash FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    assert_eq!(still_id, rotated_pw_id);
    assert_eq!(still_status, "REVOKED");
    assert_eq!(still_hash, replacement_hash);
    Ok(())
}

async fn check_concurrent_factor_incarnation_race(
    pool: &PgPool,
    env: &TestEnvironment,
) -> TestResult {
    // The shared fixture pool has only two links, both held by the contenders.
    // Observe their lock wait through a third, independently owned runtime link.
    let mut observer = sqlx::PgConnection::connect_with(pool.connect_options().as_ref()).await?;
    let pw_hash = hash_password(&Uuid::new_v4().to_string())?;
    for isolation in ["READ COMMITTED", "REPEATABLE READ"] {
        for totp in [false, true] {
            for commit_first in [true, false] {
                let first = Uuid::new_v4();
                let second = Uuid::new_v4();
                for user in [first, second] {
                    sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')")
                        .bind(user).bind(env.environment_id).bind(format!("race-{user}"))
                        .execute(pool).await?;
                    sqlx::query("INSERT INTO aegaeon.end_user_totp_replay_state(environment_id,end_user_id) VALUES($1,$2)")
                        .bind(env.environment_id).bind(user).execute(pool).await?;
                }
                // Positive control: the destination's fixture passes every non-race
                // constraint. Roll back so its active-factor index stays empty.
                let mut control = pool.begin().await?;
                insert_contested_factor(
                    &mut control,
                    totp,
                    env.environment_id,
                    second,
                    Uuid::new_v4(),
                    &pw_hash,
                )
                .await?;
                control.rollback().await?;

                let contested = Uuid::new_v4();
                let mut owner = pool.begin().await?;
                sqlx::query(&format!("SET TRANSACTION ISOLATION LEVEL {isolation}"))
                    .execute(&mut *owner)
                    .await?;
                let owner_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *owner)
                    .await?;
                insert_contested_factor(
                    &mut owner,
                    false,
                    env.environment_id,
                    first,
                    contested,
                    &pw_hash,
                )
                .await?;
                sqlx::query("DELETE FROM aegaeon.end_user_password_credentials WHERE id=$1")
                    .bind(contested)
                    .execute(&mut *owner)
                    .await?;
                let other_pool = pool.clone();
                let hash = pw_hash.clone();
                let environment = env.environment_id;
                let (entered, entered_rx) = tokio::sync::oneshot::channel();
                let mut waiter = tokio::spawn(async move {
                    let mut tx = other_pool.begin().await?;
                    sqlx::query(&format!("SET TRANSACTION ISOLATION LEVEL {isolation}"))
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("SET LOCAL statement_timeout='8s'")
                        .execute(&mut *tx)
                        .await?;
                    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                        .fetch_one(&mut *tx)
                        .await?;
                    let _ = entered.send(pid);
                    let result = insert_contested_factor(
                        &mut tx,
                        totp,
                        environment,
                        second,
                        contested,
                        &hash,
                    )
                    .await;
                    match result {
                        Ok(()) => {
                            tx.commit().await?;
                            Ok(None)
                        }
                        Err(error) => {
                            let detail = error.as_database_error().map(|e| {
                                (e.code().map(|c| c.into_owned()), e.message().to_owned())
                            });
                            tx.rollback().await?;
                            detail.map(Some).ok_or(error)
                        }
                    }
                });
                let waited = tokio::time::timeout(Duration::from_secs(5), async {
                    let pid = entered_rx.await?;
                    loop {
                        let blocked: bool =
                            sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                                .bind(owner_pid)
                                .bind(pid)
                                .fetch_one(&mut observer)
                                .await?;
                        if blocked {
                            return Ok::<(), Box<dyn std::error::Error>>(());
                        }
                        if waiter.is_finished() {
                            return Err("contender did not wait on the registry owner".into());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                if !matches!(waited, Ok(Ok(()))) {
                    owner.rollback().await?;
                    waiter.abort();
                    let _ = waiter.await;
                    return Err(format!("registry blocking was not observed: {waited:?}").into());
                }
                if commit_first {
                    owner.commit().await?;
                } else {
                    owner.rollback().await?;
                }
                let outcome = match tokio::time::timeout(Duration::from_secs(10), &mut waiter).await
                {
                    Ok(result) => result??,
                    Err(error) => {
                        waiter.abort();
                        let _ = waiter.await;
                        return Err(error.into());
                    }
                };
                if commit_first {
                    let (code, message) = outcome.ok_or("retired UUID unexpectedly reused")?;
                    if code.as_deref() == Some("P0001") {
                        assert_eq!(
                            message,
                            if totp {
                                "retired factor identity reuse"
                            } else {
                                "invalid password credential incarnation"
                            }
                        );
                    } else {
                        assert_eq!(isolation, "REPEATABLE READ");
                        assert_eq!(code.as_deref(), Some("40001"));
                    }
                } else {
                    assert!(
                        outcome.is_none(),
                        "rolled-back birth must allow a fresh claim: {outcome:?}"
                    );
                }
                let ledger: (Uuid, bool) = sqlx::query_as("SELECT end_user_id, retired_at IS NOT NULL FROM aegaeon.end_user_retired_factor_ids WHERE factor_id=$1")
                    .bind(contested).fetch_one(pool).await?;
                assert_eq!(
                    ledger,
                    if commit_first {
                        (first, true)
                    } else {
                        (second, false)
                    }
                );
                let live: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM aegaeon.end_user_password_credentials WHERE id=$1) + (SELECT count(*) FROM aegaeon.end_user_totp_factors WHERE id=$1)")
                    .bind(contested).fetch_one(pool).await?;
                assert_eq!(live, i64::from(!commit_first));
            }
        }
    }
    observer.close().await?;
    Ok(())
}

async fn insert_contested_factor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    totp: bool,
    environment: Uuid,
    user: Uuid,
    factor: Uuid,
    hash: &str,
) -> Result<(), sqlx::Error> {
    if totp {
        sqlx::query("INSERT INTO aegaeon.end_user_totp_factors(environment_id,end_user_id,id,algorithm,envelope_version,wrapping_key_id,encrypted_seed) VALUES($1,$2,$3,'SHA256',1,$4,$5)")
            .bind(environment).bind(user).bind(factor).bind(Uuid::new_v4())
            .bind([0x55_u8; 64].as_slice()).execute(&mut **tx).await?;
    } else {
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(id,end_user_id,password_hash,status) VALUES($1,$2,$3,'ACTIVE')")
            .bind(factor).bind(user).bind(hash).execute(&mut **tx).await?;
    }
    Ok(())
}

async fn check_introspection_amr_and_pre580_cutover_guards(
    pool: &PgPool,
    env: &TestEnvironment,
    user: Uuid,
    subject: &str,
    local: &LocalCredentialAuthority,
) -> TestResult {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    // (1) Both JSON and signed JWT introspection (`application/token-introspection+jwt`)
    //     publish verified `amr` from `BearerTokenMeta`.
    let mut state = crate::web::test_support::test_app_state(pool.clone(), env).await?;
    state.keys.jwt_introspection = Some(std::sync::Arc::new(
        crate::kms::InMemoryPublicJwtKeyManager::new()?,
    ));

    let now = SystemTime::now();
    let access = AccessToken::new(
        "introspect-client".to_owned(),
        subject.to_owned(),
        Some("openid read".to_owned()),
        300,
    );
    let mut meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id: access.token.clone(),
        client_id: "introspect-client".to_owned(),
        user_id: subject.to_owned(),
        granted_scopes: vec!["openid".to_owned(), "read".to_owned()],
        audience: "https://resource.example/api".to_owned(),
        sender_binding: None,
        authorization_details: None,
        auth_time_epoch_secs: Some(1_700_000_000),
        acr: Some("urn:test:acr:hwk".to_owned()),
        issued_at: now,
        expires_at: now + Duration::from_secs(300),
        refresh_parent: None,
    });
    meta.local_authentication = Some(local.clone());
    meta.amr = Some(local.amr_strings());

    // Under default `legacy_password_only`, an `AttestedHardwareKey` token fails
    // live policy recheck (`offline_permission::current`) and introspects inactive.
    let inactive_under_legacy = crate::web::token_lifecycle::active_introspection_body_for_tests(
        &state,
        &access,
        Some(&meta),
    )
    .await
    .map_err(|r| format!("introspection failed: {}", r.status()))?;
    assert_eq!(inactive_under_legacy["active"], serde_json::json!(false));

    let mut cfg = (*state.cfg).clone();
    cfg.enable_jwt_introspection = true;
    cfg.local_auth_policy = all_profiles_policy();
    state.cfg = std::sync::Arc::new(cfg);

    let body = crate::web::token_lifecycle::active_introspection_body_for_tests(
        &state,
        &access,
        Some(&meta),
    )
    .await
    .map_err(|r| format!("introspection failed: {}", r.status()))?;
    assert_eq!(body["active"], serde_json::json!(true));
    assert_eq!(body["acr"], serde_json::json!("urn:test:acr:hwk"));
    assert_eq!(body["amr"], serde_json::json!(local.amr_strings()));

    let jwt_resp = crate::web::token_lifecycle::finalize_introspection_response_for_tests(
        &state,
        crate::web::accept::Representation::Alternate,
        body,
        Some("https://resource.example/api"),
    );
    assert_eq!(jwt_resp.status(), axum::http::StatusCode::OK);
    let jwt_bytes = axum::body::to_bytes(jwt_resp.into_body(), 65536).await?;
    let jwt_str = std::str::from_utf8(&jwt_bytes)?;
    let jwt_payload: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(jwt_str.split('.').nth(1).ok_or("jwt payload")?)?,
    )?;
    assert_eq!(
        jwt_payload["token_introspection"]["amr"],
        serde_json::json!(local.amr_strings())
    );
    assert_eq!(
        jwt_payload["token_introspection"]["acr"],
        serde_json::json!("urn:test:acr:hwk")
    );

    check_saved_authentication_binding(pool, &state, &access, &meta, env).await?;

    // (2) Pre-#580 `invitations::Recipient` without `"version"` decodes with version=0
    //     (canonical round-trip intact) and is rejected on live check.
    let scope = crate::organizations::Scope {
        environment_id: env.environment_id,
        domain_id: Uuid::new_v4(),
    };
    let raw_legacy_recipient = serde_json::json!({
        "binding": {
            "scope": {
                "environment_id": env.environment_id,
                "domain_id": scope.domain_id
            },
            "issuer": env.issuer_url,
            "client_id": "legacy-client",
            "client_registration_id": Uuid::new_v4(),
            "subject": subject,
            "user_id": user,
            "root_id": "legacy-root",
            "dpop_jkt": "legacy-jkt"
        },
        "identity_revision": 1,
        "auth_time": 100,
        "expires_at": 2_000_000_000
    });
    let parsed_legacy_recipient: crate::organizations::invitations::Recipient =
        serde_json::from_value(raw_legacy_recipient.clone())?;
    assert_eq!(parsed_legacy_recipient.version, 0);
    assert_eq!(
        serde_json::to_value(&parsed_legacy_recipient)?,
        raw_legacy_recipient
    );
    Ok(())
}

async fn check_saved_authentication_binding(
    pool: &PgPool,
    state: &crate::web::AppState,
    access: &AccessToken,
    meta: &BearerTokenMeta,
    env: &TestEnvironment,
) -> TestResult {
    let mut stale = meta.clone();
    stale.auth_time_epoch_secs = None;
    assert!(!crate::web::offline_permission::current(state, &stale)
        .await
        .map_err(|r| format!("currentness: {}", r.status()))?);
    stale = meta.clone();
    stale.acr = Some("urn:test:acr:passkey".into());
    assert!(!crate::web::offline_permission::current(state, &stale)
        .await
        .map_err(|r| format!("ACR: {}", r.status()))?);
    // A saved ACR moved to another profile cannot retroactively change this token.
    let mut reassigned = state.clone();
    let mut cfg = (*state.cfg).clone();
    cfg.local_auth_policy.attested_hardware_key.acr = Some("urn:test:acr:new-hwk".into());
    cfg.local_auth_policy.passkey_uv.acr = meta.acr.clone();
    reassigned.cfg = std::sync::Arc::new(cfg);
    assert!(!crate::web::offline_permission::current(&reassigned, meta)
        .await
        .map_err(|r| format!("reassigned ACR: {}", r.status()))?);
    let native = TokenStore::from_postgres(PostgresGrantDatabase::new(
        pool.clone(),
        &crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id),
    ));
    crate::web::test_support::seed_test_projection(
        pool,
        env,
        &meta.client_id,
        &meta.user_id,
        serde_json::json!([meta.audience]),
        serde_json::json!({"roles":["USER"],"organization_roles":[]}),
    )
    .await?;
    let grant = crate::application_authorization::store::capture(
        pool,
        env.environment_id,
        state.issuer.as_str(),
        &meta.client_id,
        &meta.user_id,
    )
    .await?
    .ok_or("projection missing")?;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(pool.connect_options().as_ref().clone())
        .await?;
    let mut limited = state.clone();
    limited.db_pool = single.clone();
    let mut caller_guard = crate::application_authorization::store::lock_current(
        &single,
        env.environment_id,
        state.issuer.as_str(),
        &grant,
    )
    .await?;
    assert!(caller_guard.is_some());
    crate::web::offline_permission::token_publication(
        &limited,
        &native,
        None,
        crate::web::offline_permission::LocalAuthentication {
            authority: meta.local_authentication.as_ref(),
            authenticated_at: meta.auth_time_epoch_secs,
            acr: meta.acr.as_deref(),
        },
        &meta.client_id,
        &meta.user_id,
        &mut caller_guard,
    )
    .await
    .map_err(|r| format!("publication: {}", r.status()))?;
    assert!(
        caller_guard.is_some(),
        "caller projection guard must survive native publication preflight"
    );
    check_projection_lock_through_publication(
        pool,
        state,
        &native,
        access,
        meta,
        &grant,
        caller_guard,
    )
    .await?;
    single.close().await;
    let user = meta
        .local_authentication
        .as_ref()
        .ok_or("local authority missing")?
        .end_user_id();
    sqlx::query("UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1")
        .bind(user)
        .bind(meta.auth_time_epoch_secs)
        .execute(pool)
        .await?;
    let body =
        crate::web::token_lifecycle::active_introspection_body_for_tests(state, access, Some(meta))
            .await
            .map_err(|r| format!("cutoff: {}", r.status()))?;
    assert_eq!(body["active"], serde_json::json!(false));
    let mut fresh = meta.clone();
    fresh.auth_time_epoch_secs = meta.auth_time_epoch_secs.map(|time| time + 1);
    assert!(crate::web::offline_permission::current(state, &fresh)
        .await
        .map_err(|r| format!("fresh: {}", r.status()))?);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL (and optional Redis) with current schema and restricted runtime role"]
async fn pg_two_axis_shared_redis_multi_factor_isolation_policy_tightening_and_passkey_only_guards(
) -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let result = exercise_two_axis(&pool).await;
    pool.close().await;
    result
}

async fn exercise_two_axis(pool: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    check_passkey_only_password_reset_refusal(pool, &env).await?;
    check_concurrent_factor_incarnation_race(pool, &env).await?;

    let enrolled = enroll_initial_factors(pool, &env).await?;
    let namespace = format!("two-axis-ns-{}", enrolled.user);
    let pg_sessions = AuthSessionStore {
        backend: AuthSessionBackend::Postgres(PostgresAuthSessions::new(
            pool.clone(),
            namespace.clone(),
            aegaeon_crypto::rand::random_array(),
        )),
        ttl_secs: 300,
        max_sessions: 32,
    };
    let mem_sessions = AuthSessionStore::new_process_local_with_limits_for_tests(300, 32);
    let redis_url = std::env::var("AEGAEON_TEST_REDIS_URL").ok();
    let redis_prefix = format!("two-axis-redis:{{{}}}", enrolled.user);
    let redis_sessions = match redis_url.as_deref() {
        Some(url) => Some(super::redis_auth_session_store_for_test(
            url,
            &redis_prefix,
        )?),
        None => None,
    };

    let grant_db = PostgresGrantDatabase::new(
        pool.clone(),
        &crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id),
    );
    let codes = AuthCodeStore::from_postgres(grant_db.clone(), Duration::from_secs(300))?;
    let tokens = TokenStore::from_postgres(grant_db);
    let policy = all_profiles_policy();

    let pw_factor = VerifiedLocalFactor {
        kind: LocalFactorKind::Password,
        factor_id: enrolled.pw_id,
        security_revision: 1,
    };
    let k1_factor = VerifiedLocalFactor {
        kind: LocalFactorKind::WebAuthn,
        factor_id: enrolled.passkey_k1,
        security_revision: 1,
    };
    let k2_factor = VerifiedLocalFactor {
        kind: LocalFactorKind::WebAuthn,
        factor_id: enrolled.hw_k2,
        security_revision: 1,
    };
    let t1_factor = VerifiedLocalFactor {
        kind: LocalFactorKind::Totp,
        factor_id: enrolled.totp_t1,
        security_revision: 1,
    };

    let auth_passkey_k1 = LocalCredentialAuthority::new_v2(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        1,
        LocalAuthProfile::PasskeyUv,
        vec![AmrValue::User, AmrValue::Mfa],
        vec![k1_factor],
    )?;
    let auth_hw_k2 = LocalCredentialAuthority::new_v2(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        1,
        LocalAuthProfile::AttestedHardwareKey,
        vec![AmrValue::Hwk, AmrValue::User, AmrValue::Mfa],
        vec![k2_factor],
    )?;
    let auth_pwd_totp = LocalCredentialAuthority::new_v2(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        1,
        LocalAuthProfile::PasswordPlusTotp,
        vec![AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        vec![pw_factor, t1_factor],
    )?;
    let auth_pwd_hw = LocalCredentialAuthority::new_v2(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        1,
        LocalAuthProfile::AttestedHardwareKey,
        vec![AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa],
        vec![pw_factor, k2_factor],
    )?;
    let auth_legacy_v1 = LocalCredentialAuthority::new_v1_for_test(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        enrolled.pw_id,
        1,
    );

    let art_k1 = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_passkey_k1,
    )
    .await?;
    let art_k2 = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_hw_k2,
    )
    .await?;
    let art_pwd_totp = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_pwd_totp,
    )
    .await?;
    let art_pwd_hw = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_pwd_hw,
    )
    .await?;
    let art_v1 = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_legacy_v1,
    )
    .await?;

    // Verify `inventory-browser-session-origins.sql` flags the single legacy v1 session.
    let inv_script = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/operations/inventory-browser-session-origins.sql"
    ));
    let inv_select = inv_script
        .find("SELECT\n")
        .and_then(|start| {
            inv_script[start..]
                .find(";\n\nCOMMIT;")
                .map(|end| &inv_script[start..start + end])
        })
        .ok_or("SELECT query not found in inventory-browser-session-origins.sql")?;
    let inv_rows = sqlx::query(inv_select).fetch_all(pool).await?;
    let ns_row = inv_rows
        .iter()
        .find(|r| r.try_get::<String, _>("namespace").ok().as_deref() == Some(namespace.as_str()))
        .ok_or("inventory row for legacy v1 session missing")?;
    assert_eq!(ns_row.try_get::<i64, _>("unupgraded_local_sessions")?, 1);
    assert_eq!(ns_row.try_get::<i64, _>("ambiguous_sessions")?, 0);

    // (a) Enrolling a 3rd WebAuthn credential K3 leaves account revision/cutoff and all existing grants live.
    insert_webauthn(
        pool,
        env.environment_id,
        enrolled.user,
        b"cred-k3",
        true,
        false,
        AAGUID_PASSKEY,
    )
    .await?;
    let account_state: (i64, i64) = sqlx::query_as(
        "SELECT organization_identity_revision,organization_reauthentication_after FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(enrolled.user)
    .fetch_one(pool)
    .await?;
    assert_eq!(account_state, (1, 0));
    for art in [&art_k1, &art_k2, &art_pwd_totp, &art_pwd_hw, &art_v1] {
        assert_surface_liveness(
            pool,
            &pg_sessions,
            &mem_sessions,
            redis_sessions.as_ref(),
            &codes,
            &tokens,
            &policy,
            &enrolled.subject,
            art,
            true,
        )
        .await?;
    }

    // (b) Revoking WebAuthn credential K1 invalidates ONLY K1-backed grants; K2, P1+T1, P1+K2, and v1(P1) stay live.
    sqlx::query(
        "UPDATE aegaeon.end_user_webauthn_credentials SET revoked_at=1700000100,security_revision=security_revision+1 WHERE id=$1",
    )
    .bind(enrolled.passkey_k1)
    .execute(pool)
    .await?;
    assert_surface_liveness(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &policy,
        &enrolled.subject,
        &art_k1,
        false,
    )
    .await?;
    for art in [&art_k2, &art_pwd_totp, &art_pwd_hw, &art_v1] {
        assert_surface_liveness(
            pool,
            &pg_sessions,
            &mem_sessions,
            redis_sessions.as_ref(),
            &codes,
            &tokens,
            &policy,
            &enrolled.subject,
            art,
            true,
        )
        .await?;
    }

    // (c) #321 Password reset rotates P1 -> P2 without advancing account revision/cutoff,
    // invalidating P1+T1, P1+K2, and v1(P1) while keeping passwordless K2 completely live!
    let mut tx = pool.begin().await?;
    let reset_tok = issue_recovery_token(
        &mut tx,
        enrolled.user,
        RecoveryTokenPurpose::PasswordReset,
        900,
        None,
        None,
    )
    .await?;
    tx.commit().await?;
    let next_password = Uuid::new_v4().to_string();
    let next_pw_hash = hash_password(&next_password)?;
    let redeemed = redeem_recovery_token(
        pool,
        &env.issuer_url,
        &reset_tok.token,
        RecoveryTokenPurpose::PasswordReset,
        &next_pw_hash,
        "req-two-axis-reset",
    )
    .await?
    .ok_or("password reset redemption failed")?;
    let after_reset: (i64, i64) = sqlx::query_as(
        "SELECT organization_identity_revision,organization_reauthentication_after FROM aegaeon.end_users WHERE id=$1",
    )
    .bind(enrolled.user)
    .fetch_one(pool)
    .await?;
    assert_eq!(
        after_reset,
        (1, 0),
        "password reset must not advance account-wide revision or cutoff"
    );
    assert_ne!(redeemed.authority.primary_factor_id(), enrolled.pw_id);

    for art in [&art_pwd_totp, &art_pwd_hw, &art_v1] {
        assert_surface_liveness(
            pool,
            &pg_sessions,
            &mem_sessions,
            redis_sessions.as_ref(),
            &codes,
            &tokens,
            &policy,
            &enrolled.subject,
            art,
            false,
        )
        .await?;
    }
    // Passwordless hardware key K2 remains completely live across password reset!
    assert_surface_liveness(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &policy,
        &enrolled.subject,
        &art_k2,
        true,
    )
    .await?;

    // (d) TOTP rotation/revocation invalidates P2+T1 while keeping P2 (PasswordOnly) and K2 live.
    let p2_only = authenticate_local_user(pool, &env.issuer_url, &enrolled.subject, &next_password)
        .await?
        .ok_or("P2 login failed")?
        .authority;
    let (p2_id, p2_rev) = p2_only
        .password_factor()
        .ok_or("missing P2 password factor")?;
    let p2_factor = VerifiedLocalFactor {
        kind: LocalFactorKind::Password,
        factor_id: p2_id,
        security_revision: p2_rev.ok_or("missing P2 security_revision")?,
    };
    let auth_p2_t1 = LocalCredentialAuthority::new_v2(
        env.issuer_url.clone(),
        env.environment_id,
        enrolled.user,
        enrolled.subject.clone(),
        1,
        LocalAuthProfile::PasswordPlusTotp,
        vec![AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        vec![p2_factor, t1_factor],
    )?;
    let art_p2_only = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &p2_only,
    )
    .await?;
    let art_p2_t1 = publish_all_surfaces(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &enrolled.subject,
        env.environment_id,
        enrolled.user,
        &auth_p2_t1,
    )
    .await?;

    sqlx::query(
        "UPDATE aegaeon.end_user_totp_factors SET revoked_at=1700000200,security_revision=security_revision+1 WHERE id=$1",
    )
    .bind(enrolled.totp_t1)
    .execute(pool)
    .await?;
    assert_surface_liveness(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &policy,
        &enrolled.subject,
        &art_p2_t1,
        false,
    )
    .await?;
    assert_surface_liveness(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &policy,
        &enrolled.subject,
        &art_p2_only,
        true,
    )
    .await?;
    assert_surface_liveness(
        pool,
        &pg_sessions,
        &mem_sessions,
        redis_sessions.as_ref(),
        &codes,
        &tokens,
        &policy,
        &enrolled.subject,
        &art_k2,
        true,
    )
    .await?;

    // (e) Policy tightening: removing AAGUID_HW from allowed_aaguids or requiring phishing-resistance
    // immediately fails live policy checks for non-matching authorities without DB mutation.
    let mut phishing_only = policy.clone();
    phishing_only.require_phishing_resistant = true;
    check_introspection_amr_and_pre580_cutover_guards(
        pool,
        &env,
        enrolled.user,
        &enrolled.subject,
        &auth_hw_k2,
    )
    .await?;
    {
        let mut tx = pool.begin().await?;
        let req_ceiling = Ceiling {
            scopes: BTreeSet::from(["openid".to_owned(), "offline_access".to_owned()]),
            privileges: BTreeSet::new(),
        };
        assert!(
            remembered_consent::lock_live_for_origin_with_policy(
                &mut tx,
                &art_p2_only.consent_authority,
                Some(OriginKind::Local),
                Some(art_p2_only.consent_id),
                &req_ceiling,
                Some(&phishing_only),
            )
            .await?
            .is_none(),
            "phishing-resistant policy floor must hide password-only remembered consent"
        );
        assert!(
            remembered_consent::get_with_policy(
                &mut tx,
                env.environment_id,
                enrolled.user,
                art_p2_only.consent_id,
                Some(&phishing_only),
            )
            .await?
            .is_none(),
            "phishing-resistant policy floor must filter password-only consent from overview get"
        );
        assert!(
            remembered_consent::get_with_policy(
                &mut tx,
                env.environment_id,
                enrolled.user,
                art_k2.consent_id,
                Some(&phishing_only),
            )
            .await?
            .is_some(),
            "hardware-key consent must remain visible under phishing-resistant policy floor"
        );
        tx.rollback().await?;
    }
    let mut conn = pool.acquire().await?;
    assert!(
        !p2_only
            .current_under_policy_on(
                &mut conn,
                &enrolled.subject,
                Some(&phishing_only),
                None,
                false
            )
            .await?
    );
    assert!(
        auth_hw_k2
            .current_under_policy_on(
                &mut conn,
                &enrolled.subject,
                Some(&phishing_only),
                None,
                false
            )
            .await?
    );
    let mut other_aaguid_policy = phishing_only;
    other_aaguid_policy.hardware.allowed_aaguids.clear();
    other_aaguid_policy
        .hardware
        .allowed_aaguids
        .insert([0xFE; 16]);
    assert!(
        !auth_hw_k2
            .current_under_policy_on(
                &mut conn,
                &enrolled.subject,
                Some(&other_aaguid_policy),
                None,
                false,
            )
            .await?
    );
    drop(conn);

    check_renamed_subject_consent_overview(pool, &env, &art_p2_only, &p2_only, &policy).await?;

    // (f) Account-wide event (advancing organization_identity_revision, as in lost-factor recovery or status change)
    // invalidates ALL remaining passwordless and password-backed sessions, codes, tokens, and consents together!
    sqlx::query(
        "UPDATE aegaeon.end_users
         SET organization_identity_revision = organization_identity_revision + 1,
             organization_reauthentication_after = 1700000300
         WHERE id = $1",
    )
    .bind(enrolled.user)
    .execute(pool)
    .await?;
    for art in [&art_k2, &art_p2_only] {
        assert_surface_liveness(
            pool,
            &pg_sessions,
            &mem_sessions,
            redis_sessions.as_ref(),
            &codes,
            &tokens,
            &policy,
            &enrolled.subject,
            art,
            false,
        )
        .await?;
    }

    if let Some(url) = redis_url.as_deref() {
        let _ = super::clear_redis_auth_session_store_for_test(url, &redis_prefix);
    }
    Ok(())
}

async fn check_renamed_subject_consent_overview(
    pool: &PgPool,
    env: &TestEnvironment,
    current: &GrantArtifacts,
    local: &LocalCredentialAuthority,
    policy: &LocalAuthPolicy,
) -> TestResult {
    let mut stale = serde_json::to_value(local)?;
    stale["subject"] = serde_json::json!("previous-subject");
    let stale: LocalCredentialAuthority = serde_json::from_value(stale)?;
    let mut authority = current.consent_authority.clone();
    authority.token_resource = "https://resource.example/stale-subject".into();
    let mut tx = pool.begin().await?;
    let decision = remembered_consent::remember_with_origin(
        &mut tx,
        &authority,
        &remembered_consent::OriginBinding::Local(
            stale,
            policy
                .evaluate_achieved_acr(local.achieved_profile(), None)
                .map_err(|_| "stale ACR")?
                .map(str::to_owned),
        ),
        &remembered_consent::Ceiling {
            scopes: std::collections::BTreeSet::from(["openid".into(), "offline_access".into()]),
            privileges: Default::default(),
        },
        300,
    )
    .await?;
    let remembered_consent::Decision::Remembered(stale_id) = decision else {
        return Err("save stale fixture".into());
    };
    tx.commit().await?;
    let first = Uuid::from_u128(current.consent_id.as_u128() / 2);
    let admin = crate::web::test_support::test_admin_pool(pool).await?;
    sqlx::query("UPDATE aegaeon.remembered_consents SET id=$2 WHERE id=$1")
        .bind(stale_id)
        .bind(first)
        .execute(&admin)
        .await?;
    admin.close().await;
    let mut tx = pool.begin().await?;
    let page = remembered_consent::list_with_policy(
        &mut tx,
        env.environment_id,
        local.end_user_id(),
        None,
        Some(policy),
    )
    .await?;
    assert!(!page.items.iter().any(|item| item.id == first));
    assert!(page.items.iter().any(|item| item.id == current.consent_id));
    tx.rollback().await?;
    Ok(())
}

async fn check_projection_lock_through_publication(
    pool: &PgPool,
    state: &crate::web::AppState,
    native: &TokenStore,
    access: &AccessToken,
    meta: &BearerTokenMeta,
    grant: &crate::application_authorization::grant::Grant,
    guard: Option<crate::application_authorization::store::PublicationGuard>,
) -> TestResult {
    let mut writer = sqlx::PgConnection::connect_with(pool.connect_options().as_ref()).await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut writer)
        .await?;
    let environment = state.environment_id;
    let client = meta.client_id.clone();
    let subject = meta.user_id.clone();
    let mut mutations = tokio::task::JoinSet::new();
    mutations.spawn(async move {
        sqlx::query("UPDATE aegaeon.application_authorizations SET revision=2,source_revision=2,enabled=false WHERE environment_id=$1 AND client_id=$2 AND subject=$3")
            .bind(environment).bind(client).bind(subject).execute(&mut writer).await?;
        writer.close().await?;
        Ok::<_,sqlx::Error>(())
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')")
                .bind(pid).fetch_one(pool).await?;
            if waiting { return Ok::<_,sqlx::Error>(()); }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await??;
    let mut published = meta.clone();
    published.application_grant = Some(grant.clone());
    native
        .store_issued_grant_async(access.clone(), None, published)
        .await?;
    assert!(
        mutations.try_join_next().is_none(),
        "projection mutation crossed token publication"
    );
    crate::web::offline_permission::finish_publication(guard)
        .await
        .map_err(|r| format!("publication finish: {}", r.status()))?;
    tokio::time::timeout(Duration::from_secs(3), mutations.join_next())
        .await?
        .ok_or("projection writer missing")???;
    Ok(())
}
