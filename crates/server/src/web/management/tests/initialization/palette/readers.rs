use super::*;

pub(super) async fn check(
    app: &axum::Router,
    cookie: &str,
    pool: &PgPool,
    team: Uuid,
    environment: Uuid,
    active: &str,
    issuer_host: &str,
) -> ManagementTestResult {
    let base = format!("/api/v1/teams/{team}/environments/{environment}");
    let profile = json!({
        "name":"Reviewed palette", "profileType":"DOWNSTREAM", "isDefault":true,
        "requirePkce":true, "requireStateParameter":true, "requireIssParameter":true,
        "senderConstrained":"DPOP", "enforceRefreshSenderBinding":true,
        "allowedGrantTypes":["authorization_code","refresh_token"],
        "tokenEndpointAuthMethodsAllowed":["client_secret_basic"]
    });
    let mut upstream = profile.clone();
    upstream["profileType"] = json!("UPSTREAM");
    upstream["name"] = json!("Upstream identity");
    let profiles = format!("{base}/oauthProfiles");
    let post = |path: &str, data| request(path, data, cookie, "https://admin.aegaeon.test", true);
    send(app, post(&profiles, upstream), StatusCode::CREATED).await?;
    let connection = json!({
        "baseConfigurationVersionId":active, "name":"Reviewed palette",
        "connectionIdentifier":"palette-fixture", "issuerUrl":"https://upstream.example.test",
        "clientId":"example", "clientAuthMethod":"client_secret_basic", "clientSecret":"test-upstream-secret"
    });
    for (collection, field, create, patch) in [
        (
            "oauthProfiles",
            "oauthProfile",
            profile,
            json!({"name":"Updated profile"}),
        ),
        (
            "connections",
            "connection",
            connection,
            json!({"baseConfigurationVersionId":active,"name":"Updated connection"}),
        ),
    ] {
        let path = format!("{base}/{collection}");
        send(app, read(&path, cookie), StatusCode::OK).await?;
        let (created, _) = send(app, post(&path, create), StatusCode::CREATED).await?;
        let object = format!(
            "{path}/{}",
            created[field]["id"].as_str().ok_or("object id")?
        );
        let (_, tag) = send(app, read(&object, cookie), StatusCode::OK).await?;
        let mut req = post(&object, patch.clone());
        *req.method_mut() = Method::PATCH;
        req.headers_mut()
            .insert(IF_MATCH, tag.ok_or("object ETag")?);
        let (updated, _) = send(app, req, StatusCode::OK).await?;
        assert_eq!(updated[field]["name"], patch["name"]);
    }
    // The policy under test applies to an existing registration in this revision.
    let management = crate::web::test_support::test_management_pool(pool).await?;
    let registration: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.clients(environment_id,configuration_version_id,client_identifier,name,client_type,
         redirect_uris,allowed_grant_types,allowed_scopes,token_endpoint_authentication_method,dpop_bound_access_tokens)
         VALUES ($1,$2,'palette-app','Web','CONFIDENTIAL',ARRAY['https://web.example.test/cb'],
         ARRAY['authorization_code','refresh_token'],ARRAY['openid','offline_access'],'client_secret_basic',true) RETURNING id"
    ).bind(environment).bind(Uuid::parse_str(active)?).fetch_one(&management).await?;
    management.close().await;
    let userinfo = crate::resource_audience::userinfo(&format!("https://{issuer_host}"));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grantKind", "oidc_offline")
        .append_pair("resource", &userinfo)
        .finish();
    let uri = format!("{base}/clients/{registration}/offline-consent-policies");
    let (policy, _) = send(app, read(&format!("{uri}?{query}"), cookie), StatusCode::OK).await?;
    assert!(policy["currentRegistration"].is_object(), "{policy}");
    let enable = json!({"baseConfigurationVersionId":active,
        "expectedPolicyRevision":0,"target":{"kind":"oidc_offline","resource":userinfo,"audience":null},
        "change":{"action":"enable","firstParty":true,"expectedRegistration":policy["currentRegistration"],"conditions":{"reference":"policy-1",
            "description":"Continue approved access","scopes":["openid","offline_access"],"privileges":[],"lifetimeSeconds":86400}}});
    let mut req = request(&uri, enable, cookie, "https://admin.aegaeon.test", true);
    *req.method_mut() = Method::PUT;
    let (enabled, _) = send(app, req, StatusCode::OK).await?;
    assert_eq!(enabled["effective"], true);
    Ok(())
}
