use super::*;
use serde_json::{json, Value};

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: &str,
    data: Value,
) -> crate::web::test_support::TestResult<(StatusCode, Value)> {
    let mut req = request(uri, data, cookie, "https://admin.aegaeon.test", true);
    *req.method_mut() = method;
    let res = app.clone().oneshot(req).await?;
    let status = res.status();
    let bytes = body::to_bytes(res.into_body(), 65536).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

#[tokio::test]
#[ignore = "requires PostgreSQL with CREATEDB; runs with the management login"]
async fn pg_offline_consent_policy_enforces_operator_revision_and_explicit_reenable(
) -> ManagementTestResult {
    let (control, pool, name) = database_with_management().await?;
    let result: ManagementTestResult = async {
        let init = initialize_management(&pool, &input()).await?;
        let env = init.environment_id;
        let config = init.configuration_version_id;
        let profile: Uuid = sqlx::query_scalar(
            "INSERT INTO aegaeon.oauth_profiles(environment_id,configuration_version_id,name,profile_type,is_default,allowed_grant_types,token_endpoint_auth_methods_allowed)
             VALUES($1,$2,'web','DOWNSTREAM',true,ARRAY['authorization_code','refresh_token'],ARRAY['client_secret_basic']) RETURNING id"
        ).bind(env).bind(config).fetch_one(&pool).await?;
        sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=jsonb_set(configuration_document,'{policy,oidcEnabled}','true') WHERE id=$1")
            .bind(config).execute(&pool).await?;
        let client: Uuid = sqlx::query_scalar(
            "INSERT INTO aegaeon.clients(environment_id,configuration_version_id,client_identifier,name,client_type,redirect_uris,allowed_grant_types,allowed_scopes,token_endpoint_authentication_method,oauth_profile_id,dpop_bound_access_tokens)
             VALUES($1,$2,'web','Web','CONFIDENTIAL',ARRAY['https://web.example/cb'],ARRAY['authorization_code','refresh_token'],ARRAY['email','offline_access','openid'],'client_secret_basic',$3,true) RETURNING id"
        ).bind(env).bind(config).bind(profile).fetch_one(&pool).await?;
        let (app, cookie) = authenticated_app(&pool).await?;
        let uri = format!("/api/v1/teams/{}/environments/{env}/clients/{client}/offline-consent-policies",init.team_id);
        let resource = crate::resource_audience::userinfo(&format!("https://{}",init.issuer_host));
        let query = url::form_urlencoded::Serializer::new(String::new()).append_pair("grantKind","oidc_offline").append_pair("resource",&resource).finish();
        let lookup = format!("{uri}?{query}");
        let read = || call(&app, Method::GET, &lookup, &cookie, json!({}));
        let write = |data| call(&app, Method::PUT, &uri, &cookie, data);
        let (status, initial) = read().await?;
        assert_eq!(status,StatusCode::OK,"{initial}");
        assert_eq!(initial["effective"],false);
        assert!(initial["currentRegistration"].is_object(),"{initial}");
        let enable = |binding:&Value, revision:i64| json!({
            "baseConfigurationVersionId":config,"expectedPolicyRevision":revision,
            "target":{"kind":"oidc_offline","resource":resource,"audience":null},
            "change":{"action":"enable","firstParty":true,"expectedRegistration":binding,
              "conditions":{"reference":"policy-1","description":"Process approved profile data after sign-out",
              "scopes":["openid","email","offline_access"],"privileges":[],"lifetimeSeconds":86400}}
        });
        let first = enable(&initial["currentRegistration"],0);
        let mut no_assertion = first.clone();
        no_assertion["change"]["firstParty"] = false.into();
        assert_eq!(write(no_assertion).await?.0,StatusCode::BAD_REQUEST);
        let (status, active) = write(first.clone()).await?;
        assert_eq!(status,StatusCode::OK,"{active}");
        assert_eq!(active["effective"],true);
        let mut writer = pool.begin().await?;
        sqlx::query("SELECT id FROM aegaeon.environments WHERE id=$1 FOR UPDATE")
            .bind(env).fetch_one(&mut *writer).await?;
        sqlx::query("SELECT id FROM aegaeon.clients WHERE id=$1 FOR UPDATE")
            .bind(client).fetch_one(&mut *writer).await?;
        sqlx::query("SELECT id FROM aegaeon.offline_consent_policies WHERE client_registration_id=$1 FOR UPDATE")
            .bind(client).fetch_one(&mut *writer).await?;
        let while_locked = tokio::time::timeout(std::time::Duration::from_secs(3), read()).await;
        writer.rollback().await?;
        let (status, snapshot) = while_locked??;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(snapshot["effective"], true);

        assert_eq!(write(first).await?.0,StatusCode::CONFLICT);
        for value in [false,true] {
            sqlx::query("UPDATE aegaeon.clients SET dpop_bound_access_tokens=$2 WHERE id=$1").bind(client).bind(value).execute(&pool).await?;
            let (s,observed) = read().await?;
            assert_eq!(s,StatusCode::OK,"{observed}");
            assert_eq!(observed["effective"],false);
        }
        let rev = active["policy"]["binding"]["policyRevision"].as_i64().ok_or("revision")?;
        assert_eq!(write(enable(&initial["currentRegistration"],rev)).await?.0,StatusCode::CONFLICT);
        let (_,now) = read().await?;
        let (status,reenabled) = write(enable(&now["currentRegistration"],rev)).await?;
        assert_eq!(status,StatusCode::OK,"{reenabled}");
        assert_eq!(reenabled["effective"],true);
        let withdraw = json!({"baseConfigurationVersionId":config,"expectedPolicyRevision":rev+1,
            "target":{"kind":"oidc_offline","resource":resource,"audience":null},
            "change":{"action":"withdraw","policyId":active["policy"]["binding"]["policyId"]}});
        sqlx::query("UPDATE aegaeon.team_memberships SET role='READONLY' WHERE team_id=$1").bind(init.team_id).execute(&pool).await?;
        assert_eq!(write(withdraw.clone()).await?.0,StatusCode::FORBIDDEN);
        sqlx::query("UPDATE aegaeon.team_memberships SET role='OWNER' WHERE team_id=$1").bind(init.team_id).execute(&pool).await?;
        let (status,withdrawn) = write(withdraw).await?;
        assert_eq!(status,StatusCode::OK,"{withdrawn}");
        assert_eq!(withdrawn["effective"],false);
        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM aegaeon.audit_events WHERE environment_id=$1 AND event_type='management.client.offline_consent_policy.updated.v1'")
            .bind(env).fetch_one(&pool).await?;
        assert_eq!(events,3);
        Ok(())
    }.await;
    finish(result, cleanup(control, pool, &name).await)
}
