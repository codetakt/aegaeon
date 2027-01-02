//! Actual code exchange from the session returned by the mounted TOTP flow.
//! This covers the trusted issuer pipeline; it does not claim `/authorize`
//! continuation, client authentication or an HTTP `/token` round trip.
use super::*;
use crate::authcode::{
    AuthorizationCodeIssueInput, AuthorizationRequest, TokenIssuer, TokenRequest, TokenResponse,
};
use crate::oidc::{OidcConfig, OidcSigningKey};
use crate::web::auth_session::AuthSession;
use serde_json::{json, Value};

pub(super) async fn assert_session_id_token(
    state: &AppState,
    sid: &str,
    session: &AuthSession,
) -> TestResult {
    let state = state.clone();
    let sid = sid.to_owned();
    let session = session.clone();
    tokio::task::spawn_blocking(move || {
        issue_and_verify(&state, &sid, &session).map_err(|error| error.to_string())
    })
    .await??;
    Ok(())
}

fn issue_and_verify(state: &AppState, sid: &str, session: &AuthSession) -> TestResult {
    // The native-form fixture does not enable discovery or configure its
    // TokenIssuer for openid. A separate issuer supplier consumes the actual
    // Redis authentication context without expanding application permissions.
    let oidc = oidc_fixture(state)?;
    let issuer =
        TokenIssuer::new_process_local_for_tests(Arc::new(crate::kms::InMemoryKeyManager::new()))
            .with_issuer(state.issuer.as_str().to_owned())
            .with_oidc(Some(oidc.clone()));
    let request: AuthorizationRequest = serde_json::from_value(json!({
        "dpop_jkt":null,"response_type":"code","client_id":"native-totp-client",
        "redirect_uri":"https://application.example/callback","scope":"openid",
        "nonce":"native-totp-nonce",
        "code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method":"S256"
    }))?;
    let mut input = AuthorizationCodeIssueInput::new(
        request,
        session.user_id.clone(),
        true,
        i64::try_from(session.auth_time_epoch_secs)?,
    );
    input.auth_session_id = Some(sid.into());
    input.acr = session.acr.clone();
    input.amr = session.amr.clone();
    input.local_authentication = session.local_authentication.clone();
    let (code, _) = issuer.issue_authorization_code_with_local_profile(input)?;
    let request: TokenRequest = serde_json::from_value(json!({
        "grant_type":"authorization_code","code":code,"client_id":"native-totp-client",
        "redirect_uri":"https://application.example/callback",
        "code_verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    }))?;
    let TokenResponse::Success {
        id_token: Some(token),
        ..
    } = issuer.exchange_code_for_tokens(request, None)?
    else {
        return Err("ID token missing from trusted issuer exchange".into());
    };
    let header = jsonwebtoken::decode_header(&token)?;
    let jwks = serde_json::to_value(oidc.jwks())?;
    let jwk = jwks["keys"]
        .as_array()
        .ok_or("JWK set")?
        .iter()
        .find(|key| key["kid"].as_str() == header.kid.as_deref())
        .ok_or("ID token signer")?;
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk.clone())?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[state.issuer.as_str()]);
    validation.set_audience(&["native-totp-client"]);
    let claims = jsonwebtoken::decode::<Value>(
        &token,
        &jsonwebtoken::DecodingKey::from_jwk(&jwk)?,
        &validation,
    )?
    .claims;
    assert_eq!(claims["sub"], session.user_id);
    assert_eq!(claims["auth_time"], session.auth_time_epoch_secs);
    assert_eq!(claims["acr"], TOTP_ACR);
    assert_eq!(claims["amr"], json!(["pwd", "otp", "mfa"]));
    assert_eq!(claims["nonce"], "native-totp-nonce");
    Ok(())
}

fn oidc_fixture(state: &AppState) -> TestResult<OidcConfig> {
    let pem = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rsa2048-private.pk8.pem"
    ));
    Ok(OidcConfig {
        issuer: state.issuer.as_str().to_owned(),
        id_token_ttl_secs: 300,
        discovery_enabled: true,
        userinfo_enabled: true,
        logout_enabled: false,
        backchannel_logout_enabled: false,
        logout_session_ttl_secs: 600,
        backchannel_logout_timeout_secs: 2,
        require_nonce: true,
        signing_key: OidcSigningKey::from_rsa_pem("native-totp-signing-key".into(), pem)?,
        request_object_encryption_key: None,
    })
}
