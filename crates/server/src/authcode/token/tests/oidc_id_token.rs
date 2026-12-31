#[test]
fn test_oidc_id_token_emission() -> TestResult {
    let issuer = TokenIssuer::new_process_local_for_tests(Arc::new(InMemoryKeyManager::new()))
        .with_oidc(Some(enabled_oidc_config()?));

    let auth_req = AuthorizationRequest {
        dpop_jkt: None,
        response_type: "code".to_string(),
        client_id: "test_client".to_string(),
        iss: None,
        redirect_uri: Some("https://example.com/callback".to_string()),
        resource: None,
        authorization_details: None,
        scope: Some("openid profile".to_string()),
        state: Some("xyz".to_string()),
        nonce: Some("nonce-123".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        request_uri: None,
        request_object: None,
        request_object_claims: None,
        acr_values: None,
        max_age: None,
    };

    let (code, _) = must_ok!(
        issuer.issue_authorization_code_with_local_profile(AuthorizationCodeIssueInput {
            auth_session_id: Some("auth-session-id-token-emission".to_string()),
            ..AuthorizationCodeIssueInput::new(auth_req, "user123".to_string(), true, 0)
        }),
        "authorization code",
    );

    let token_req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code),
        redirect_uri: Some("https://example.com/callback".to_string()),
        client_id: "test_client".to_string(),
        client_secret: Some("secret".to_string()),
        refresh_token: None,
        code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
        resource: None,
        request_object_claims: None,
    };

    match must_ok!(
        issuer.exchange_code_for_tokens(token_req, None),
        "token response",
    ) {
        TokenResponse::Success { id_token, .. } => {
            assert!(id_token.is_some(), "expected id_token for openid scope");
        }
        other => fail_test!("expected success response, got {other:?}"),
    }
    Ok(())
}

#[test]
fn test_openid_scope_rejected_without_oidc() {
    let issuer = TokenIssuer::new_process_local_for_tests(Arc::new(InMemoryKeyManager::new()));
    let auth_req = AuthorizationRequest {
        dpop_jkt: None,
        response_type: "code".to_string(),
        client_id: "test_client".to_string(),
        iss: None,
        redirect_uri: Some("https://example.com/callback".to_string()),
        resource: None,
        authorization_details: None,
        scope: Some("openid profile".to_string()),
        state: Some("xyz".to_string()),
        nonce: Some("nonce-123".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        request_uri: None,
        request_object: None,
        request_object_claims: None,
        acr_values: None,
        max_age: None,
    };

    let result = issuer.issue_authorization_code(auth_req, "user123".to_string());
    assert!(result.is_err());
}

#[test]
fn test_openid_scope_rejected_without_auth_session_context() -> TestResult {
    let issuer = TokenIssuer::new_process_local_for_tests(Arc::new(InMemoryKeyManager::new()))
        .with_oidc(Some(enabled_oidc_config()?));
    let auth_req = AuthorizationRequest {
        dpop_jkt: None,
        response_type: "code".to_string(),
        client_id: "test_client".to_string(),
        iss: None,
        redirect_uri: Some("https://example.com/callback".to_string()),
        resource: None,
        authorization_details: None,
        scope: Some("openid profile".to_string()),
        state: Some("xyz".to_string()),
        nonce: Some("nonce-123".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        request_uri: None,
        request_object: None,
        request_object_claims: None,
        acr_values: None,
        max_age: None,
    };

    let err = must_err!(
        issuer.issue_authorization_code(auth_req, "user123".to_string()),
        "authorization code without auth-session context",
    );
    assert_eq!(
        err,
        "auth session context is required when requesting the openid scope"
    );
    Ok(())
}

#[tokio::test]
async fn oidc_subject_format_refusal_preserves_authorization_code() -> TestResult {
    let issuer = TokenIssuer::new_process_local_for_tests(Arc::new(InMemoryKeyManager::new()))
        .with_oidc(Some(enabled_oidc_config()?));

    let auth_req = AuthorizationRequest {
        dpop_jkt: None,
        response_type: "code".to_string(),
        client_id: "test_client".to_string(),
        iss: None,
        redirect_uri: Some("https://example.com/callback".to_string()),
        resource: None,
        authorization_details: None,
        scope: Some("openid profile".to_string()),
        state: Some("xyz".to_string()),
        nonce: Some("nonce-123".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        request_uri: None,
        request_object: None,
        request_object_claims: None,
        acr_values: None,
        max_age: None,
    };

    let (code, _) = must_ok!(
        issuer.issue_authorization_code_with_local_profile(AuthorizationCodeIssueInput {
            auth_session_id: Some("auth-session-id-token-emission".to_string()),
            ..AuthorizationCodeIssueInput::new(auth_req, "é".to_string(), true, 0)
        }),
        "authorization code",
    );

    let token_req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.clone()),
        redirect_uri: Some("https://example.com/callback".to_string()),
        client_id: "test_client".to_string(),
        client_secret: Some("secret".to_string()),
        refresh_token: None,
        code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
        resource: None,
        request_object_claims: None,
    };

    for asynchronous in [false, true] {
        let response = if asynchronous {
            issuer
                .exchange_code_for_tokens_bound_with_grant_policy_async(
                    token_req.clone(),
                    None,
                    None,
                    true,
                    true,
                )
                .await?
        } else {
            issuer.exchange_code_for_tokens(token_req.clone(), None)?
        };
        assert!(matches!(response, TokenResponse::Error { error, .. } if error == "server_error"));
        assert!(issuer.code_store.try_get_code(&code)?.is_some());
    }
    Ok(())
}

#[test]
fn test_oidc_id_token_emits_local_authority_amr_and_achieved_acr_on_exchange_and_refresh(
) -> TestResult {
    use aegaeon_pure::local_auth::policy::{AmrValue, LocalAuthProfile};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let issuer = TokenIssuer::new_process_local_for_tests(Arc::new(
        crate::kms::InMemoryPublicJwtKeyManager::new().map_err(|e| e.to_string())?,
    ))
    .with_issuer("https://issuer.example".to_owned())
    .with_jwt_access_tokens_enabled(true)
    .with_oidc(Some(enabled_oidc_config()?));
    let local = crate::local_credentials::LocalCredentialAuthority::new_v2(
        "https://issuer.example".to_owned(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        "user123".to_owned(),
        2,
        LocalAuthProfile::AttestedHardwareKey,
        vec![AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa],
        vec![
            crate::local_credentials::VerifiedLocalFactor {
                kind: crate::local_credentials::LocalFactorKind::Password,
                factor_id: uuid::Uuid::new_v4(),
                security_revision: 3,
            },
            crate::local_credentials::VerifiedLocalFactor {
                kind: crate::local_credentials::LocalFactorKind::WebAuthn,
                factor_id: uuid::Uuid::new_v4(),
                security_revision: 1,
            },
        ],
    )?;

    let auth_req = AuthorizationRequest {
        dpop_jkt: None,
        response_type: "code".to_string(),
        client_id: "test_client".to_string(),
        iss: None,
        redirect_uri: Some("https://example.com/callback".to_string()),
        resource: None,
        authorization_details: None,
        scope: Some("openid offline_access".to_string()),
        state: Some("xyz".to_string()),
        nonce: Some("nonce-amr".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        request_uri: None,
        request_object: None,
        request_object_claims: None,
        acr_values: None,
        max_age: None,
    };

    let mut issue_input =
        AuthorizationCodeIssueInput::new(auth_req, "user123".to_string(), true, 1_700_000_000);
    issue_input.auth_session_id = Some("sid-local-amr".to_string());
    issue_input.acr = Some("urn:aegaeon:acr:hardware".to_string());
    issue_input.amr = Some(local.amr_strings());
    issue_input.local_authentication = Some(local.clone());

    let (code, _) = must_ok!(
        issuer.issue_authorization_code_with_local_profile(issue_input),
        "authorization code with local authority",
    );

    let expected_amr = Some(vec![
        "pwd".to_string(),
        "hwk".to_string(),
        "mfa".to_string(),
    ]);

    let (initial_jwt, initial_at_jwt, refresh_token) = match must_ok!(
        issuer.exchange_code_for_tokens(
            TokenRequest {
                grant_type: "authorization_code".to_string(),
                code: Some(code),
                redirect_uri: Some("https://example.com/callback".to_string()),
                client_id: "test_client".to_string(),
                client_secret: Some("secret".to_string()),
                refresh_token: None,
                code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string()),
                resource: None,
                request_object_claims: None,
            },
            None,
        ),
        "code exchange",
    ) {
        TokenResponse::Success {
            id_token: Some(jwt),
            refresh_token: Some(rt),
            access_token,
            ..
        } => {
            let meta = must_some!(
                issuer.token_store.try_get_bearer_meta(&access_token)?,
                "access token meta"
            );
            assert_eq!(meta.amr, expected_amr);
            assert_eq!(meta.local_authentication, Some(local.clone()));
            let stored_rt = must_some!(
                issuer.token_store.try_get_refresh_token(&rt)?,
                "initial refresh token record"
            );
            assert_eq!(
                stored_rt.acr.as_deref(),
                Some("urn:aegaeon:acr:hardware")
            );
            assert_eq!(stored_rt.amr, expected_amr);
            assert_eq!(stored_rt.local_authentication, Some(local.clone()));
            (jwt, access_token, rt)
        }
        other => fail_test!("expected id_token + refresh_token, got {other:?}"),
    };

    let decode_claims = |jwt: &str| -> Result<serde_json::Value, String> {
        let payload = jwt.split('.').nth(1).ok_or("missing jwt payload")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|e| format!("base64 decode: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("json decode: {e}"))
    };

    let initial_claims = decode_claims(&initial_jwt)?;
    assert_eq!(
        initial_claims["acr"],
        serde_json::json!("urn:aegaeon:acr:hardware")
    );
    assert_eq!(
        initial_claims["amr"],
        serde_json::json!(["pwd", "hwk", "mfa"])
    );
    let initial_at_claims = decode_claims(&initial_at_jwt)?;
    assert_eq!(
        initial_at_claims["acr"],
        serde_json::json!("urn:aegaeon:acr:hardware")
    );
    assert_eq!(
        initial_at_claims["amr"],
        serde_json::json!(["pwd", "hwk", "mfa"])
    );

    match must_ok!(
        issuer.refresh_access_token(&refresh_token, None, None),
        "refresh grant",
    ) {
        TokenResponse::Success {
            access_token,
            refresh_token: Some(rotated_rt),
            ..
        } => {
            let refreshed_at_claims = decode_claims(&access_token)?;
            assert_eq!(
                refreshed_at_claims["acr"],
                serde_json::json!("urn:aegaeon:acr:hardware")
            );
            assert_eq!(
                refreshed_at_claims["amr"],
                serde_json::json!(["pwd", "hwk", "mfa"])
            );
            let meta = must_some!(
                issuer.token_store.try_get_bearer_meta(&access_token)?,
                "refreshed access token meta"
            );
            assert_eq!(meta.acr.as_deref(), Some("urn:aegaeon:acr:hardware"));
            assert_eq!(meta.amr, expected_amr);
            assert_eq!(meta.local_authentication, Some(local.clone()));
            let stored_rotated = must_some!(
                issuer.token_store.try_get_refresh_token(&rotated_rt)?,
                "rotated refresh token record"
            );
            assert_eq!(
                stored_rotated.acr.as_deref(),
                Some("urn:aegaeon:acr:hardware")
            );
            assert_eq!(stored_rotated.amr, expected_amr);
            assert_eq!(stored_rotated.local_authentication, Some(local));
        }
        other => fail_test!("expected refreshed access + refresh token, got {other:?}"),
    }

    // Device-flow / direct bearer minting preserves verified auth_time, acr, and amr,
    // while omitting amr when None.
    let expected_amr_vec = vec!["pwd".to_owned(), "hwk".to_owned(), "mfa".to_owned()];
    let device_jwt = issuer.mint_bearer_access_token(crate::authcode::BearerAccessTokenMint {
        application_grant: None,
        client_id: "device_client",
        subject: "user123",
        scope: Some("read"),
        audience: "https://api.example/resource",
        issued_at: std::time::SystemTime::now(),
        expires_in: 300,
        auth_time_epoch_secs: Some(1_700_000_000),
        acr: Some("urn:aegaeon:acr:hardware"),
        amr: Some(&expected_amr_vec),
        cnf: None,
    })?;
    let device_claims = decode_claims(&device_jwt)?;
    assert_eq!(device_claims["auth_time"], serde_json::json!(1_700_000_000));
    assert_eq!(
        device_claims["acr"],
        serde_json::json!("urn:aegaeon:acr:hardware")
    );
    assert_eq!(
        device_claims["amr"],
        serde_json::json!(["pwd", "hwk", "mfa"])
    );

    let unauthenticated_jwt =
        issuer.mint_bearer_access_token(crate::authcode::BearerAccessTokenMint {
            application_grant: None,
            client_id: "service_client",
            subject: "service_client",
            scope: Some("read"),
            audience: "https://api.example/resource",
            issued_at: std::time::SystemTime::now(),
            expires_in: 300,
            auth_time_epoch_secs: None,
            acr: None,
            amr: None,
            cnf: None,
        })?;
    let unauthenticated_claims = decode_claims(&unauthenticated_jwt)?;
    assert!(unauthenticated_claims.get("amr").is_none());
    assert!(unauthenticated_claims.get("acr").is_none());

    // Pre-#580 persisted `"origin": "local"` offline payload decodes cleanly to
    // LegacyUnboundLocal without storage/codec errors.
    let decoded_legacy_origin: crate::offline_consent::Origin =
        serde_json::from_value(serde_json::json!("local"))
            .map_err(|e| format!("legacy origin decode: {e}"))?;
    assert_eq!(
        decoded_legacy_origin,
        crate::offline_consent::Origin::LegacyUnboundLocal
    );
    assert_eq!(
        serde_json::to_value(&decoded_legacy_origin)
            .map_err(|e| format!("legacy origin encode: {e}"))?,
        serde_json::json!("local")
    );
    Ok(())
}
