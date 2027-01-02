//! #581-H1: a role granted after sign-in is enforced on every `/authorize`
//! path by the live-session recheck, before any step-up short circuit.
use crate::local_credentials::{LocalCredentialAuthority, VerifiedLocalFactor};
use crate::web::auth_session::{AuthSessionTimes, SessionAuthentication};
use crate::web::authorization_consent_tests::{authorize_uri, fixture};
use crate::web::test_support::{
    setup_test_environment, test_pg_pool, update_test_policy, TestResult,
};
use crate::web::AppState;
use aegaeon_pure::local_auth::{
    authority::LocalFactorKind,
    policy::{AmrValue, LocalAuthProfile},
};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    Extension,
};
use std::net::SocketAddr;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD_ACR: &str = "urn:test:acr:password";
const PASSKEY_ACR: &str = "urn:test:acr:passkey";
const ROLE: &str = "org-admin";

struct Answer {
    status: StatusCode,
    location: String,
    body: String,
}

/// The `Location` header as text: empty when the response has none, and an
/// error (never a silent default) when the header is not visible ASCII.
fn location_text(value: Option<&axum::http::HeaderValue>) -> TestResult<String> {
    match value {
        Some(value) => Ok(value.to_str()?.to_owned()),
        None => Ok(String::new()),
    }
}

/// A browser page's already-decoded `Location`: empty when there is none
/// (at most one value, so collecting concatenates nothing).
fn page_location(location: Option<String>) -> String {
    location.into_iter().collect()
}

/// #581 A-M1: the shared `Location` helpers keep the header text, answer
/// an empty string only for an absent header, and never default an
/// invalid header value.
#[test]
fn location_helpers_keep_the_header_and_refuse_invalid_bytes() {
    let value = axum::http::HeaderValue::from_static("/auth/login?x=1");
    assert_eq!(
        location_text(Some(&value)).ok().as_deref(),
        Some("/auth/login?x=1")
    );
    assert_eq!(location_text(None).ok().as_deref(), Some(""));
    let invalid = axum::http::HeaderValue::from_bytes(b"/\xff").expect("opaque header bytes");
    assert!(location_text(Some(&invalid)).is_err());
    assert_eq!(page_location(Some("/consent".to_owned())), "/consent");
    assert_eq!(page_location(None), "");
}

impl Answer {
    fn login_required(&self) -> bool {
        self.location.contains("error=login_required")
            || self.body.contains("\"error\":\"login_required\"")
    }
    /// The request proceeds past authentication (consent form or code).
    fn proceeds(&self) -> bool {
        self.body.contains("name=\"transaction\"")
            || self.location.contains("code=")
            || (self.status == StatusCode::OK && self.body.contains("\"code\":"))
    }
    /// Diagnostic page excerpt for assertion messages.
    fn excerpt(&self) -> String {
        let text = self
            .body
            .split("<main")
            .nth(1)
            .unwrap_or(&self.body)
            .chars()
            .take(600)
            .collect::<String>();
        text.replace('\n', " ")
    }
    /// The interactive answer for a request without a usable session.
    fn asks_for_sign_in(&self, anonymous: &Self) -> bool {
        !self.proceeds()
            && !anonymous.proceeds()
            && self.status == anonymous.status
            && self.location.split('?').next() == anonymous.location.split('?').next()
    }
}

async fn get(state: &AppState, sid: Option<&str>, uri: &str) -> TestResult<Answer> {
    let mut request = Request::get(uri);
    if let Some(sid) = sid {
        request = request.header(header::COOKIE, format!("aegaeon_auth_session={sid}"));
    }
    let app = crate::web::router::build_router(state.clone()).layer(Extension(ConnectInfo(
        SocketAddr::from(([127, 0, 0, 1], 12345)),
    )));
    let response = app.oneshot(request.body(Body::empty())?).await?;
    let status = response.status();
    let location = location_text(response.headers().get(header::LOCATION))?;
    let body = String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
    Ok(Answer {
        status,
        location,
        body,
    })
}

fn with(uri: &str, pairs: &[(&str, &str)]) -> TestResult<String> {
    Ok(format!("{uri}&{}", serde_urlencoded::to_string(pairs)?))
}

struct Subject {
    issuer: String,
    user: Uuid,
    subject: String,
    synced: Uuid,
    bound: Uuid,
    domain: Uuid,
    organization: Uuid,
}

async fn subject(state: &AppState) -> TestResult<Subject> {
    let pool = &state.db_pool;
    let env = state.environment_id;
    let issuer: String = sqlx::query_scalar(
        "SELECT issuer_url FROM aegaeon.active_runtime_environments WHERE environment_id=$1",
    )
    .bind(env)
    .fetch_one(pool)
    .await?;
    let user = Uuid::new_v4();
    let subject = format!("h1-{user}");
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env)
    .bind(&subject)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_user_webauthn_handles(environment_id,end_user_id,user_handle) VALUES($1,$2,$3)",
    )
    .bind(env)
    .bind(user)
    .bind(aegaeon_crypto::rand::random_array::<32>().as_slice())
    .execute(pool)
    .await?;
    let mut ids = Vec::new();
    let rp_hash =
        aegaeon_crypto::hash::sha256_digest(state.runtime_authority.issuer_host().as_bytes());
    for backup_eligible in [true, false] {
        ids.push(
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO aegaeon.end_user_webauthn_credentials(
                 environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,
                 backup_eligible,backup_state,aaguid,rp_id_hash,requested_conveyance,registered_at
             ) VALUES($1,$2,$3,-7,$4,0,$5,false,$6,$7,'none',1700000000) RETURNING id",
            )
            .bind(env)
            .bind(user)
            .bind(Uuid::new_v4().as_bytes().as_slice())
            .bind(aegaeon_crypto::rand::random_array::<65>().as_slice())
            .bind(backup_eligible)
            .bind(Uuid::new_v4().as_bytes().as_slice())
            .bind(rp_hash.as_slice())
            .fetch_one(pool)
            .await?,
        );
    }
    let domain = Uuid::new_v4();
    let organization = Uuid::new_v4();
    sqlx::query("INSERT INTO aegaeon.authorization_domains (id,environment_id,name,enabled,is_default) VALUES ($1,$2,$3,true,false)")
        .bind(domain).bind(env).bind(format!("h1-{domain}")).execute(pool).await?;
    sqlx::query("INSERT INTO aegaeon.organization_role_definitions (environment_id,domain_id,role_key,privileges,manages_members,assignable_roles) VALUES ($1,$2,$3,'[\"documents.read\"]',false,'[]'), ($1,$2,'member','[\"documents.read\"]',false,'[]')")
        .bind(env).bind(domain).bind(ROLE).execute(pool).await?;
    sqlx::query("INSERT INTO aegaeon.application_organizations(id,environment_id,domain_id,external_id,state) VALUES($1,$2,$3,'h1-org','active')")
        .bind(organization).bind(env).bind(domain).execute(pool).await?;
    sqlx::query("INSERT INTO aegaeon.organization_memberships(environment_id,domain_id,organization_id,end_user_id,incarnation,state,roles) VALUES($1,$2,$3,$4,gen_random_uuid(),'active','[\"member\"]')")
        .bind(env).bind(domain).bind(organization).bind(user).execute(pool).await?;
    Ok(Subject {
        issuer,
        user,
        subject,
        synced: ids[0],
        bound: ids[1],
        domain,
        organization,
    })
}

impl Subject {
    fn passkey(&self, state: &AppState, credential: Uuid) -> TestResult<LocalCredentialAuthority> {
        Ok(LocalCredentialAuthority::new_v2(
            self.issuer.clone(),
            state.environment_id,
            self.user,
            self.subject.clone(),
            1,
            LocalAuthProfile::PasskeyUv,
            vec![AmrValue::User],
            vec![VerifiedLocalFactor {
                kind: LocalFactorKind::WebAuthn,
                factor_id: credential,
                security_revision: 1,
            }],
        )?)
    }

    /// A fresh `PasskeyUv` browser session, as `finish_login` issues it after
    /// a WebAuthn ceremony (also at the end of an `acr_values` step-up).
    async fn session(&self, state: &AppState, credential: Uuid) -> TestResult<String> {
        let local = self.passkey(state, credential)?;
        Ok(state
            .browser_auth
            .auth_sessions
            .try_create_bound_async(
                self.subject.clone(),
                AuthSessionTimes::local(crate::web::now_epoch_secs()?),
                SessionAuthentication {
                    acr: Some(PASSKEY_ACR.into()),
                    amr: Some(local.amr_strings()),
                    local: Some(local),
                    ..Default::default()
                },
            )
            .await?
            .ok_or("passkey session")?)
    }

    async fn set_membership(&self, state: &AppState, membership: &str, roles: &str) -> TestResult {
        let roles: serde_json::Value = serde_json::from_str(roles)?;
        sqlx::query("UPDATE aegaeon.organization_memberships SET state=$1, roles=$2, revision=revision+1 WHERE environment_id=$3 AND domain_id=$4 AND organization_id=$5 AND end_user_id=$6")
            .bind(membership).bind(roles).bind(state.environment_id).bind(self.domain)
            .bind(self.organization).bind(self.user).execute(&state.db_pool).await?;
        Ok(())
    }
}

async fn recheck(state: &AppState, sid: &str) -> TestResult<bool> {
    let mut current = state
        .browser_auth
        .auth_sessions
        .try_get_async(sid.to_owned())
        .await?;
    let policy = state.cfg.effective_local_auth_policy();
    let session = current.as_ref().ok_or("session fixture must exist")?;
    let local = session
        .local_authentication
        .as_ref()
        .ok_or("local authority")?;
    assert!(
        local.session_satisfies_policy(&policy, session.acr.as_deref(), None),
        "fixture session must satisfy the local policy"
    );
    let mut conn = state.db_pool.acquire().await?;
    let factors_live = local
        .current_under_policy_on(&mut conn, &session.user_id, Some(&policy), None, false)
        .await?;
    drop(conn);
    assert!(factors_live, "fixture factors must be live");
    super::recheck_live_local_session(state, &policy, &mut current, &state.issuer)
        .await
        .map_err(|response| format!("recheck failed with {}", response.status()))?;
    Ok(current.is_some())
}

/// Every path: plain, `prompt=none`, `acr_values` and `max_age` step-up.
fn paths(state: &AppState) -> TestResult<Vec<(&'static str, String)>> {
    let plain = authorize_uri(state, None)?;
    Ok(vec![
        ("plain", plain.clone()),
        ("prompt=none", authorize_uri(state, Some("none"))?),
        ("acr_values", with(&plain, &[("acr_values", PASSKEY_ACR)])?),
        ("max_age", with(&plain, &[("max_age", "3600")])?),
        (
            "prompt=none+acr_values",
            with(
                &authorize_uri(state, Some("none"))?,
                &[("acr_values", PASSKEY_ACR)],
            )?,
        ),
    ])
}

async fn assert_refused(state: &AppState, sid: &str, case: &str) -> TestResult {
    for (name, uri) in paths(state)? {
        let anonymous = get(state, None, &uri).await?;
        let answer = get(state, Some(sid), &uri).await?;
        if name.starts_with("prompt=none") {
            assert!(
                answer.login_required(),
                "{case}/{name}: {} {} {}",
                answer.status,
                answer.location,
                answer.excerpt()
            );
        } else {
            assert!(
                answer.asks_for_sign_in(&anonymous),
                "{case}/{name}: {} {} / anonymous {} {}",
                answer.status,
                answer.location,
                anonymous.status,
                anonymous.location
            );
        }
    }
    Ok(())
}

async fn assert_accepted(state: &AppState, sid: &str, case: &str) -> TestResult {
    for (name, uri) in paths(state)? {
        let answer = get(state, Some(sid), &uri).await?;
        if name.starts_with("prompt=none") {
            assert!(
                !answer.login_required() && answer.proceeds(),
                "{case}/{name}: {} {} {}",
                answer.status,
                answer.location,
                answer.excerpt()
            );
        } else {
            assert!(
                answer.proceeds(),
                "{case}/{name}: an accepted session must reach consent: {} {} {}",
                answer.status,
                answer.location,
                answer.excerpt()
            );
        }
    }
    Ok(())
}

async fn role_policy_state() -> TestResult<AppState> {
    let pool = test_pg_pool()
        .await?
        .ok_or("isolated PostgreSQL required")?;
    let env = setup_test_environment(&pool).await?;
    let (mut state, _) = fixture(&pool, &env).await?;
    update_test_policy(&mut state, |policy| {
        use crate::policy::local_authentication::{
            LocalAuthenticationPolicy, LocalAuthenticationProfileRule,
        };
        let mut local = LocalAuthenticationPolicy::default();
        local.profiles.password_only.acr = Some(PASSWORD_ACR.into());
        local.profiles.passkey_uv = LocalAuthenticationProfileRule {
            enabled: true,
            acr: Some(PASSKEY_ACR.into()),
        };
        local.passkey.role_disallow_backup_eligible = vec![ROLE.into()];
        local.recovery.acknowledge_no_recovery_path = true;
        policy.local_authentication = Some(local);
        policy.local_password_acr = Some(PASSWORD_ACR.into());
        policy.acr_values_supported = vec![PASSWORD_ACR.into(), PASSKEY_ACR.into()];
    })
    .await?;
    assert!(!state.cfg.local_auth_role_backup.is_empty());
    Ok(state)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_581_h1_role_granted_after_passkey_sign_in_is_rechecked_on_every_authorize_path(
) -> TestResult {
    let mut state = role_policy_state().await?;
    let who = subject(&state).await?;
    // (a) A BE=1 passkey session opened before the role grant.
    let before = who.session(&state, who.synced).await?;
    let bound = who.session(&state, who.bound).await?;
    assert!(recheck(&state, &before).await?);
    assert_accepted(&state, &before, "BE=1 without listed role").await?;

    who.set_membership(&state, "active", "[\"member\",\"org-admin\"]")
        .await?;
    assert!(
        !recheck(&state, &before).await?,
        "(a) granted role must drop the BE=1 session"
    );
    assert_refused(&state, &before, "(a) BE=1 session from before the grant").await?;
    // (b) A fresh PasskeyUv session issued by a step-up completion after the
    // grant: its ACR matches `acr_values`, so the step-up gate alone would be
    // skipped (`stepup_required == false`).
    let after = who.session(&state, who.synced).await?;
    assert!(!recheck(&state, &after).await?);
    assert_refused(&state, &after, "(b) BE=1 session issued after the grant").await?;
    // A device-bound (BE=0) credential still satisfies the role.
    assert!(recheck(&state, &bound).await?);
    assert_accepted(&state, &bound, "BE=0 with listed role").await?;

    // The held-role condition is `state <> 'removed'`, the same as the hosted
    // WebAuthn ceremony (`holds_listed_role`).
    let mut conn = state.db_pool.acquire().await?;
    let listed = [ROLE.to_string()];
    for (membership, held) in [
        ("suspended", true),
        ("invited", true),
        ("removed", false),
        ("active", true),
    ] {
        who.set_membership(&state, membership, "[\"member\",\"org-admin\"]")
            .await?;
        assert_eq!(recheck(&state, &before).await?, !held, "{membership}");
        assert_eq!(
            crate::local_auth_role_assurance::holds_listed_role(
                &mut conn,
                state.environment_id,
                who.user,
                &listed,
            )
            .await?,
            held,
            "{membership}"
        );
        let keys = crate::local_auth_role_assurance::held_role_keys(
            &mut conn,
            state.environment_id,
            who.user,
        )
        .await?;
        assert_eq!(keys.contains(ROLE), held, "{membership}");
    }
    // Exact, case-sensitive role keys in both readers.
    who.set_membership(&state, "active", "[\"Org-Admin\"]")
        .await?;
    assert!(recheck(&state, &before).await?);
    assert!(
        !crate::local_auth_role_assurance::holds_listed_role(
            &mut conn,
            state.environment_id,
            who.user,
            &listed
        )
        .await?
    );
    drop(conn);
    assert_accepted(&state, &before, "case-different role key").await?;

    // Without a configured list nothing is rechecked and the session stands.
    who.set_membership(&state, "active", "[\"org-admin\"]")
        .await?;
    assert!(!recheck(&state, &before).await?);
    update_test_policy(&mut state, |policy| {
        if let Some(local) = policy.local_authentication.as_mut() {
            local.passkey.role_disallow_backup_eligible.clear();
        }
    })
    .await?;
    assert!(state.cfg.local_auth_role_backup.is_empty());
    assert!(recheck(&state, &before).await?);
    assert_accepted(&state, &before, "empty role list").await?;
    Ok(())
}

fn transaction(answer: &Answer) -> TestResult<String> {
    Ok(answer
        .body
        .split("name=\"transaction\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .ok_or("expected a consent form")?
        .to_owned())
}

async fn post_consent(state: &AppState, sid: &str, token: &str) -> TestResult<Answer> {
    let request = Request::post("/auth/consent")
        .header(header::COOKIE, format!("aegaeon_auth_session={sid}"))
        .header(header::ORIGIN, state.issuer.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(serde_urlencoded::to_string([
            ("transaction", token),
            ("decision", "approve"),
        ])?))?;
    let app = crate::web::router::build_router(state.clone()).layer(Extension(ConnectInfo(
        SocketAddr::from(([127, 0, 0, 1], 12345)),
    )));
    let response = app.oneshot(request).await?;
    let status = response.status();
    let location = location_text(response.headers().get(header::LOCATION))?;
    let body = String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
    Ok(Answer {
        status,
        location,
        body,
    })
}

/// Make the membership read fail for the runtime role only (storage
/// failure of the role recheck), returning the grants to restore.
async fn revoke_membership_reads(admin: &sqlx::PgPool) -> TestResult<Vec<String>> {
    let grantees: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.grantee::text FROM information_schema.role_table_grants g
         JOIN pg_catalog.pg_tables t ON t.schemaname=g.table_schema AND t.tablename=g.table_name
         WHERE g.table_schema='aegaeon' AND g.table_name='organization_memberships'
           AND g.privilege_type='SELECT' AND g.grantee::text <> t.tableowner::text",
    )
    .fetch_all(admin)
    .await?;
    for grantee in &grantees {
        sqlx::query(&format!(
            "REVOKE SELECT ON aegaeon.organization_memberships FROM \"{}\"",
            grantee.replace('"', "\"\"")
        ))
        .execute(admin)
        .await?;
    }
    Ok(grantees)
}

async fn restore_membership_reads(admin: &sqlx::PgPool, grantees: &[String]) -> TestResult {
    for grantee in grantees {
        sqlx::query(&format!(
            "GRANT SELECT ON aegaeon.organization_memberships TO \"{}\"",
            grantee.replace('"', "\"\"")
        ))
        .execute(admin)
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_581_h1_consent_post_refuses_and_role_recheck_outage_is_unavailable() -> TestResult {
    let state = role_policy_state().await?;
    let who = subject(&state).await?;
    let synced = who.session(&state, who.synced).await?;
    let bound = who.session(&state, who.bound).await?;
    let plain = authorize_uri(&state, None)?;
    // Consent shown before the grant, submitted after it.
    let consent = authorize_uri(&state, Some("consent"))?;
    let shown_synced = get(&state, Some(&synced), &consent).await?;
    let shown_bound = get(&state, Some(&bound), &consent).await?;
    let (token_synced, token_bound) = (transaction(&shown_synced)?, transaction(&shown_bound)?);
    who.set_membership(&state, "active", "[\"member\",\"org-admin\"]")
        .await?;
    let refused = post_consent(&state, &synced, &token_synced).await?;
    assert!(
        refused.status.is_client_error() && !refused.location.contains("code="),
        "BE=1 consent POST after the grant: {} {} {}",
        refused.status,
        refused.location,
        refused.body
    );
    assert!(!refused.body.contains("\"code\""), "{}", refused.body);
    let approved = post_consent(&state, &bound, &token_bound).await?;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "BE=0 control: {}",
        approved.body
    );
    assert!(approved.proceeds(), "BE=0 control: {}", approved.body);

    // Storage failure of the role read: 503 temporarily_unavailable, never a
    // sign-in answer (which would mean "refused") and never a consent form.
    let admin = crate::web::test_support::test_admin_pool(&state.db_pool).await?;
    let grantees = revoke_membership_reads(&admin).await?;
    let outage = async {
        let mut results = Vec::new();
        for sid in [&synced, &bound] {
            for uri in [plain.clone(), authorize_uri(&state, Some("none"))?] {
                results.push(get(&state, Some(sid), &uri).await?);
            }
            let mut current = state
                .browser_auth
                .auth_sessions
                .try_get_async(sid.clone())
                .await?;
            let policy = state.cfg.effective_local_auth_policy();
            let error =
                super::recheck_live_local_session(&state, &policy, &mut current, &state.issuer)
                    .await
                    .err()
                    .ok_or("outage must not be a decision")?;
            assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(current.is_some(), "an outage does not drop the session");
        }
        TestResult::Ok(results)
    }
    .await;
    restore_membership_reads(&admin, &grantees).await?;
    for answer in outage? {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.body
        );
        assert!(
            answer.body.contains("temporarily_unavailable"),
            "{}",
            answer.body
        );
        assert!(answer.body.contains("role assurance recheck unavailable"));
        assert!(!answer.proceeds() && !answer.login_required());
    }
    // After recovery the decision is a refusal again, not an outage.
    assert!(
        get(&state, Some(&synced), &authorize_uri(&state, Some("none"))?)
            .await?
            .login_required()
    );
    assert!(get(&state, Some(&bound), &plain).await?.proceeds());
    admin.close().await;
    Ok(())
}

/// A local sign-in bound to a fresh `/authorize` login continuation, completed
/// through `finish_login` with a passkey authority exactly as the hosted
/// WebAuthn ceremony publishes it (`local_webauthn::publish`). Returns the
/// opaque continuation and the browser holding both cookies.
async fn passkey_login_for_continuation(
    state: &AppState,
    who: &Subject,
    credential: Uuid,
) -> TestResult<(
    String,
    crate::web::authorization_consent_tests::reauthentication::Browser,
    Answer,
)> {
    use crate::web::authorization_consent_tests::reauthentication::{field, Browser};
    let mut browser = Browser::default();
    let page = browser
        .request(state, &authorize_uri(state, None)?, None)
        .await?;
    let login = page.location.ok_or("login redirect missing")?;
    assert!(login.starts_with("/auth/login?"), "{login}");
    let page = browser.request(state, &login, None).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = field(&page.body, "csrf_token")?;
    let return_to = field(&page.body, "return_to")?;
    assert!(return_to.starts_with("/authorize?aeg_login_continue="));
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        browser
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
            .parse()?,
    );
    let environment =
        crate::local_credentials::load_runtime_environment_context(&state.db_pool, &state.issuer)
            .await?
            .ok_or("runtime environment")?;
    let response = Box::pin(crate::web::local_auth::post::finish_login(
        state,
        &state.db_pool,
        &headers,
        &crate::web::local_auth::submission::LocalLoginSubmission {
            return_to: Some(return_to.clone()),
            requested_acr: None,
            identifier: who.subject.clone(),
            password: String::new(),
            csrf_token: csrf,
        },
        crate::local_credentials::AuthenticatedLocalUser {
            end_user_id: who.user,
            subject: who.subject.clone(),
            email: None,
            environment,
            authority: who.passkey(state, credential)?,
        },
        "h1-resume",
        Some(PASSKEY_ACR.into()),
        crate::web::now_epoch_secs()?,
    ))
    .await;
    let status = response.status();
    for value in response.headers().get_all(header::SET_COOKIE) {
        let pair = value.to_str()?.split(';').next().ok_or("cookie missing")?;
        let (key, value) = pair.split_once('=').ok_or("cookie malformed")?;
        browser.cookies.insert(key.to_string(), value.to_string());
    }
    let body = String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
    Ok((
        return_to,
        browser,
        Answer {
            status,
            location: String::new(),
            body,
        },
    ))
}

async fn resume(
    state: &AppState,
    browser: &mut crate::web::authorization_consent_tests::reauthentication::Browser,
    return_to: &str,
) -> TestResult<Answer> {
    let page = browser.request(state, return_to, None).await?;
    Ok(Answer {
        status: page.status,
        location: page_location(page.location),
        body: page.body,
    })
}

/// `resume_context` itself, beyond the router's later `/authorize` decision
/// (which rechecks the same session again): `None` when it resumed.
async fn resume_directly(
    state: &AppState,
    browser: &crate::web::authorization_consent_tests::reauthentication::Browser,
    return_to: &str,
) -> TestResult<Option<Answer>> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        browser
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
            .parse()?,
    );
    match crate::web::authorize_reauthentication::resume_context(
        state,
        &headers,
        &return_to.parse()?,
        "h1-resume-direct".into(),
    )
    .await
    {
        Ok(Some(_)) => Ok(None),
        Ok(None) => Err("not a continuation".into()),
        Err(response) => {
            let status = response.status();
            let body =
                String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
            Ok(Some(Answer {
                status,
                location: String::new(),
                body,
            }))
        }
    }
}

fn refused_continuation(answer: &Answer) -> bool {
    answer.status == StatusCode::BAD_REQUEST
        && answer.body.contains("\"error\":\"invalid_request\"")
        && !answer.proceeds()
}

/// #581-H1 on the reauthentication resumption path
/// (`authorize_reauthentication::{complete, resume_context}`): a BE=1 passkey
/// session that does not satisfy the role assurance cannot resume the saved
/// authorization, whether the role was granted before or after the sign-in
/// completed; a BE=0 session resumes; a role-read outage is 503 on both the
/// completion and the resumption and never a decision.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_581_h1_reauthentication_resume_rechecks_role_and_outage_is_unavailable() -> TestResult {
    use crate::web::authorization_consent_tests::continuation_destination;
    let state = role_policy_state().await?;
    let who = subject(&state).await?;

    // Control without the role: a BE=1 passkey sign-in resumes.
    let (return_to, mut browser, done) =
        passkey_login_for_continuation(&state, &who, who.synced).await?;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(continuation_destination(&done.body)?, return_to);
    assert!(browser.cookies.contains_key("aegaeon_auth_session"));
    let resumed = resume(&state, &mut browser, &return_to).await?;
    assert!(
        resumed.proceeds(),
        "BE=1 without listed role must resume: {} {} {}",
        resumed.status,
        resumed.location,
        resumed.excerpt()
    );

    // (a) Role granted after the completion was recorded, before resumption.
    let (late_return, mut late, done) =
        passkey_login_for_continuation(&state, &who, who.synced).await?;
    assert_eq!(continuation_destination(&done.body)?, late_return);
    let (bound_return, mut bound, done) =
        passkey_login_for_continuation(&state, &who, who.bound).await?;
    assert_eq!(continuation_destination(&done.body)?, bound_return);
    let (direct_return, direct, _) =
        passkey_login_for_continuation(&state, &who, who.synced).await?;
    who.set_membership(&state, "active", "[\"member\",\"org-admin\"]")
        .await?;
    // The resumption itself refuses (not only the later `/authorize` decision).
    let refused = resume_directly(&state, &direct, &direct_return)
        .await?
        .ok_or("(a) resume_context must refuse the BE=1 session")?;
    assert!(refused_continuation(&refused), "{}", refused.body);
    let refused = resume(&state, &mut late, &late_return).await?;
    assert!(
        refused_continuation(&refused),
        "(a) BE=1 resumption after the grant: {} {} {}",
        refused.status,
        refused.location,
        refused.body
    );
    let again = resume(&state, &mut late, &late_return).await?;
    assert!(refused_continuation(&again), "(a) replay: {}", again.body);
    // The session itself is also refused on a new request.
    let sid = late
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("session")?
        .clone();
    assert!(!recheck(&state, &sid).await?);
    let accepted = resume(&state, &mut bound, &bound_return).await?;
    assert!(
        accepted.proceeds(),
        "BE=0 with listed role must resume: {} {}",
        accepted.status,
        accepted.excerpt()
    );

    // (b) Role already held when the passkey sign-in completes: `complete`
    // withholds readiness, and resumption is refused as well.
    let (early_return, mut early, done) =
        passkey_login_for_continuation(&state, &who, who.synced).await?;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let refused = resume(&state, &mut early, &early_return).await?;
    assert!(
        refused_continuation(&refused),
        "(b) BE=1 sign-in while holding the role: {} {}",
        refused.status,
        refused.body
    );

    // (c) Role-read outage: completed continuations answer 503 on resumption,
    // a completion during the outage is 503, and nothing proceeds.
    let (synced_return, mut synced, _) =
        passkey_login_for_continuation(&state, &who, who.synced).await?;
    let (device_return, mut device, _) =
        passkey_login_for_continuation(&state, &who, who.bound).await?;
    let (direct_return, direct, _) =
        passkey_login_for_continuation(&state, &who, who.bound).await?;
    let admin = crate::web::test_support::test_admin_pool(&state.db_pool).await?;
    let grantees = revoke_membership_reads(&admin).await?;
    let outage = async {
        let mut answers = vec![
            resume(&state, &mut synced, &synced_return).await?,
            resume(&state, &mut device, &device_return).await?,
        ];
        let (_, _, completion) = passkey_login_for_continuation(&state, &who, who.bound).await?;
        answers.push(completion);
        answers.push(
            resume_directly(&state, &direct, &direct_return)
                .await?
                .ok_or("an outage must not resume")?,
        );
        TestResult::Ok(answers)
    }
    .await;
    restore_membership_reads(&admin, &grantees).await?;
    for answer in outage? {
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.body
        );
        assert!(answer.body.contains("temporarily_unavailable"));
        assert!(
            answer.body.contains("role assurance recheck unavailable"),
            "{}",
            answer.body
        );
        assert!(!answer.proceeds());
    }
    admin.close().await;
    Ok(())
}
