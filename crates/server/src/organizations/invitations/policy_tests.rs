use super::*;
use crate::organizations::repository_tests::Fixture;
use aegaeon_pure::local_auth::policy::{LocalAuthPolicy, LocalAuthProfile};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and actual Redis witness"]
async fn shared_redis_organizations_invitation_recipient_rechecks_active_policy_without_account_change(
) -> TestResult {
    let f = Fixture::new().await?;
    let result = f.in_epoch(async {
        let user = f.users[1];
        let factor = Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(id,end_user_id,password_hash) VALUES($1,$2,'unused-recipient-policy-fixture')")
            .bind(factor).bind(user).execute(&f.pool).await?;
        let subject = format!("organization-user-{user}");
        let local = crate::local_credentials::LocalCredentialAuthority::new_v2_password_only(
            f.env.issuer_url.clone(), f.env.environment_id, user, subject.clone(), 1, factor, 1)?;
        let recipient = Recipient {
            version: 1,
            binding: Binding {
                scope: f.organization.scope,
                issuer: f.env.issuer_url.clone(),
                client_id: "recipient-policy-client".into(),
                client_registration_id: Uuid::new_v4(),
                subject,
                user_id: user,
                root_id: "recipient-policy-root".into(),
                dpop_jkt: "recipient-key".into(),
            },
            identity_revision: 1, auth_time: 100, expires_at: 1000,
            local_acr: None,
            local_authentication: Some(local),
        };
        let encoded = serde_json::to_value(&recipient)?;
        let recipient: Recipient = serde_json::from_value(encoded.clone())?;
        let store = crate::authcode::TokenStore::new_process_local_for_tests();
        let admission = crate::organizations::request_work::async_store::current_owner()?;
        let mut runtime = delegated::Runtime {
            store: &store, admission: &admission, issuer: &f.env.issuer_url,
            local_policy: LocalAuthPolicy::default(),
            role_backup: Default::default(),
        };
        let mut tx = f.pool.begin().await?;
        recipient.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await?;
        assert!(matches!(recipient.check(&mut tx, f.organization.scope, 130, None).await,
            Err(RepositoryError::Authority(AuthorityError::Forbidden))));
        runtime.local_policy.password_only.acr = Some("urn:test:acr:pwd".into());
        runtime.local_policy.password_plus_totp.enabled = true;
        runtime.local_policy.password_plus_totp.acr = Some("urn:test:acr:totp".into());
        assert!(runtime.local_policy.validate(&["urn:test:acr:pwd".into(), "urn:test:acr:totp".into(), "urn:test:acr:new".into()]).is_ok());
        let mut bound = recipient.clone();
        bound.local_acr = runtime.local_policy.password_only.acr.clone();
        let bound: Recipient = serde_json::from_value(serde_json::to_value(&bound)?)?;
        bound.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await?;
        assert!(recipient.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await.is_err());
        runtime.local_policy.password_only.acr = Some("urn:test:acr:new".into());
        runtime.local_policy.password_plus_totp.acr = bound.local_acr.clone();
        assert!(runtime.local_policy.validate(&["urn:test:acr:pwd".into(), "urn:test:acr:totp".into(), "urn:test:acr:new".into()]).is_ok());
        assert!(bound.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await.is_err());
        for change in [0, 1, 2] {
            runtime.local_policy = LocalAuthPolicy::default();
            match change {
                0 => {
                    runtime.local_policy.password_only.acr = Some("urn:test:acr:pwd".into());
                    runtime.local_policy.password_plus_totp.enabled = true;
                    runtime.local_policy.password_plus_totp.acr = Some("urn:test:acr:totp".into());
                    runtime.local_policy.minimum_profile = Some(LocalAuthProfile::PasswordPlusTotp);
                }
                1 => {
                    runtime.local_policy.password_only.enabled = false;
                    runtime.local_policy.passkey_uv.enabled = true;
                    runtime.local_policy.passkey_uv.acr = Some("urn:test:acr:passkey".into());
                    runtime.local_policy.require_phishing_resistant = true;
                }
                _ => {
                    runtime.local_policy.password_only.enabled = false;
                    runtime.local_policy.password_plus_totp.enabled = true;
                    runtime.local_policy.password_plus_totp.acr = Some("urn:test:acr:totp".into());
                }
            }
            assert!(runtime.local_policy.validate(&["urn:test:acr:pwd".into(), "urn:test:acr:totp".into(), "urn:test:acr:passkey".into()]).is_ok());
            assert!(matches!(recipient.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await,
                Err(RepositoryError::Authority(AuthorityError::Invalid))));
            let mut upstream = recipient.clone();
            upstream.local_authentication = None;
            upstream.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await?;
            upstream.check(&mut tx, f.organization.scope, 130, None).await?;
        }
        runtime.local_policy = LocalAuthPolicy::default();
        recipient.check(&mut tx, f.organization.scope, 130, Some(&runtime)).await?;
        tx.rollback().await?;
        assert_eq!(encoded, serde_json::to_value(&recipient)?);
        Ok(())
    }).await;
    f.cleanup(result).await
}
