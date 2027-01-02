use super::*;
use crate::organizations::{
    consent::RootAuthority,
    selected::{self, SelectedAuthority, SelectionInput},
};

async fn select(f: &Fixture, root: &RootAuthority) -> Result<SelectedAuthority, RepositoryError> {
    select_under_policy(
        f,
        root,
        &aegaeon_pure::local_auth::policy::LocalAuthPolicy::default(),
    )
    .await
}

async fn select_under_policy(
    f: &Fixture,
    root: &RootAuthority,
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
) -> Result<SelectedAuthority, RepositoryError> {
    let mut tx = f.pool.begin().await?;
    let result = selected::authorize(
        &mut tx,
        SelectionInput {
            local_policy: policy,
            role_backup: &crate::local_auth_role_assurance::RoleBackupPolicy::default(),
            original: root,
            authenticated: &root.ceiling.binding,
            request: &AccessRequest {
                detail_type: ORGANIZATION_ACCESS_TYPE.into(),
                admin_access_grant_id: None,
                identifier: f.organization.external_id.clone(),
                privileges: None,
            },
            audience: "management-api",
            parent_expires_at: 300,
            now: 120,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(result)
}
async fn current(
    f: &Fixture,
    root: &RootAuthority,
    selected: &SelectedAuthority,
    now: i64,
) -> Result<bool, RepositoryError> {
    let mut tx = f.pool.begin().await?;
    let result = selected::is_current(
        &mut tx,
        selected,
        root,
        &root.ceiling.binding,
        now,
        &aegaeon_pure::local_auth::policy::LocalAuthPolicy::default(),
        &crate::local_auth_role_assurance::RoleBackupPolicy::default(),
    )
    .await?;
    tx.commit().await?;
    Ok(result)
}

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_selected_currentness_preserves_unrelated_membership_and_exact_output(
) -> TestResult {
    let f = Fixture::new().await?;
    let result = f.in_epoch(async {
        consent::setup(&f).await?;
        let other=Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.application_organizations(id,environment_id,domain_id,external_id,state) VALUES($1,$2,$3,'別の組織','active')")
            .bind(other).bind(f.env.environment_id).bind(f.organization.scope.domain_id).execute(&f.pool).await?;
        sqlx::query("INSERT INTO aegaeon.organization_memberships(environment_id,domain_id,organization_id,end_user_id,incarnation,state,roles) VALUES($1,$2,$3,$4,$5,'active','[\"reader\"]')")
            .bind(f.env.environment_id).bind(f.organization.scope.domain_id).bind(other).bind(f.users[1]).bind(Uuid::new_v4()).execute(&f.pool).await?;
        let mut request=consent::request(&f);
        request.organizations.push(crate::organizations::consent::Selection{administrative_access:false,identifier:"別の組織".into(),privileges:vec!["documents.read".into()]});
        let root=consent::capture(&f,&request).await?.bind("actual-test-root",1000)?;
        let selected=select(&f,&root).await?;
        assert_eq!(selected.decision.authorization_details()[0]["identifier"],f.organization.external_id);
        assert_eq!(selected.decision.expires_at,300);
        assert!(current(&f,&root,&selected,299).await?);
        assert!(!current(&f,&root,&selected,300).await?);
        sqlx::query("UPDATE aegaeon.organization_memberships SET state='suspended',revision=revision+1 WHERE organization_id=$1 AND end_user_id=$2")
            .bind(other).bind(f.users[1]).execute(&f.pool).await?;
        assert!(current(&f,&root,&selected,130).await?,"other organization cancellation must not cancel this membership");
        sqlx::query("UPDATE aegaeon.organization_memberships SET state='suspended',revision=revision+1 WHERE organization_id=$1 AND end_user_id=$2")
            .bind(f.organization.id).bind(f.users[1]).execute(&f.pool).await?;
        assert!(!current(&f,&root,&selected,130).await?);
        assert!(select(&f,&root).await.is_err());
        Ok(())
    }).await;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_selected_refuses_tampering_stale_policy_and_read_only_supplier(
) -> TestResult {
    let f = Fixture::new().await?;
    let result = f
        .in_epoch(async {
            consent::setup(&f).await?;
            let root = consent::capture(&f, &consent::request(&f))
                .await?
                .bind("root", 1000)?;
            let original = select(&f, &root).await?;
            assert_eq!(original.version, 3);
            assert_eq!(original.epoch, root.consent.epoch);
            for field in ["deployment_id", "epoch", "primary_id", "token_store_id"] {
                let mut changed_root = root.clone();
                let mut changed_selection = original.clone();
                let mut epoch = serde_json::to_value(&root.consent.epoch)?;
                epoch[field] = serde_json::json!(Uuid::new_v4());
                changed_root.consent.epoch = Some(serde_json::from_value(epoch)?);
                changed_selection.epoch = changed_root.consent.epoch.clone();
                assert!(
                    !current(&f, &changed_root, &changed_selection, 130).await?,
                    "foreign {field}"
                );
                assert!(
                    select(&f, &changed_root).await.is_err(),
                    "selection foreign {field}"
                );
            }
            let mut historical = original.clone();
            historical.version = 1;
            historical.epoch = None;
            assert!(!current(&f, &root, &historical, 130).await?);
            for (field, value) in [
                (
                    "domain_revision",
                    serde_json::json!(original.domain_revision + 1),
                ),
                ("client_binding_id", serde_json::json!(Uuid::new_v4())),
                ("issued_at", serde_json::json!(20)),
            ] {
                let mut encoded = serde_json::to_value(&original)?;
                encoded[field] = value;
                let tampered: SelectedAuthority = serde_json::from_value(encoded)?;
                assert!(!current(&f, &root, &tampered, 130).await?);
            }
            let mut changed = original.clone();
            changed.decision.privileges.insert("documents.write".into());
            assert!(!current(&f, &root, &changed, 130).await?);
            changed = original.clone();
            changed.decision.expires_at = 301;
            assert!(!current(&f, &root, &changed, 130).await?);
            changed = original.clone();
            changed.decision.organization_identifier = "another".into();
            assert!(!current(&f, &root, &changed, 130).await?);
            let mut tx = f.pool.begin().await?;
            sqlx::query("SET TRANSACTION READ ONLY")
                .execute(&mut *tx)
                .await?;
            assert!(matches!(
                selected::is_current(
                    &mut tx,
                    &original,
                    &root,
                    &root.ceiling.binding,
                    130,
                    &aegaeon_pure::local_auth::policy::LocalAuthPolicy::default(),
                    &crate::local_auth_role_assurance::RoleBackupPolicy::default(),
                )
                .await,
                Err(RepositoryError::Storage(sqlx::Error::Protocol(_)))
            ));
            tx.rollback().await?;
            assert!(
                current(&f, &root, &original, 130).await?,
                "healthy primary remains usable"
            );
            sqlx::query(
                "UPDATE aegaeon.organization_client_bindings SET revision=revision+1 WHERE id=$1",
            )
            .bind(root.consent.client_binding_id)
            .execute(&f.pool)
            .await?;
            assert!(!current(&f, &root, &original, 130).await?);
            assert!(select(&f, &root).await.is_err());
            Ok(())
        })
        .await;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL; requires explicit Redis observation supplier"]
async fn shared_redis_organizations_selected_introspection_recipients_do_not_inherit_recreated_ids(
) -> TestResult {
    use crate::organizations::operators::mutations::targets::recipients::{
        self, ConfigureRecipients, Recipient,
    };
    let f = Fixture::new().await?;
    let result = f
        .in_epoch(async {
            consent::setup(&f).await?;
            let id = clients::registration(&f, "actual-rs").await?;
            let mut tx = f.pool.begin().await?;
            recipients::apply(
                &mut tx,
                f.organization.scope,
                f.env.team_id,
                &f.actor,
                "rs",
                &ConfigureRecipients {
                    expected_revision: 2,
                    audience: "management-api".into(),
                    registrations: Some(vec![id]),
                },
            )
            .await?;
            tx.commit().await?;
            let receiver = Recipient {
                client_registration_id: id,
                client_identifier: "actual-rs".into(),
            };
            let mut tx = f.pool.begin().await?;
            assert!(
                selected::recipient_current(
                    &mut tx,
                    f.organization.scope,
                    "management-api",
                    &receiver
                )
                .await?
            );
            assert!(
                !selected::recipient_current(
                    &mut tx,
                    f.organization.scope,
                    "another-target",
                    &receiver
                )
                .await?
            );
            tx.commit().await?;
            sqlx::query("DELETE FROM aegaeon.clients WHERE id=$1")
                .bind(id)
                .execute(&f.pool)
                .await?;
            let replacement = clients::registration(&f, "actual-rs").await?;
            let mut tx = f.pool.begin().await?;
            assert!(
                !selected::recipient_current(
                    &mut tx,
                    f.organization.scope,
                    "management-api",
                    &receiver
                )
                .await?
            );
            assert!(
                !selected::recipient_current(
                    &mut tx,
                    f.organization.scope,
                    "management-api",
                    &Recipient {
                        client_registration_id: replacement,
                        ..receiver
                    }
                )
                .await?
            );
            tx.commit().await?;
            Ok(())
        })
        .await;
    f.cleanup(result).await
}

mod history;

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and actual Redis witness"]
async fn shared_redis_organizations_selected_local_policy_changes_reject_retained_authority(
) -> TestResult {
    use crate::local_credentials::LocalCredentialAuthority;
    use aegaeon_pure::local_auth::policy::{LocalAuthPolicy, LocalAuthProfile};
    let f = Fixture::new().await?;
    let result = f.in_epoch(async {
        consent::setup(&f).await?;
        let factor = Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(id,end_user_id,password_hash) VALUES($1,$2,'unused-policy-fixture')")
            .bind(factor).bind(f.users[1]).execute(&f.pool).await?;
        let subject = format!("organization-user-{}", f.users[1]);
        let local = LocalCredentialAuthority::new_v2_password_only(f.env.issuer_url.clone(), f.env.environment_id, f.users[1], subject, 1, factor, 1)?;
        let policy = LocalAuthPolicy::default();
        let root = consent::capture_with_local(&f, &consent::request(&f), Some(&local), &policy).await?.bind("local-policy-root", 1000)?;
        let selected = select_under_policy(&f, &root, &policy).await?;
        let upstream = consent::capture(&f, &consent::request(&f)).await?.bind("upstream-policy-root", 1000)?;
        let upstream_selected = select(&f, &upstream).await?;
        let before = serde_json::to_value((&root, &selected))?;
        let mut mapped = policy.clone();
        mapped.password_only.acr = Some("urn:test:acr:pwd".into());
        mapped.password_plus_totp.enabled = true;
        mapped.password_plus_totp.acr = Some("urn:test:acr:totp".into());
        assert!(select_under_policy(&f,&root,&mapped).await.is_err());
        let mapped_root = consent::capture_with_local(&f,&consent::request(&f),Some(&local),&mapped)
            .await?.bind("mapped-policy-root",1000)?;
        let retained = select_under_policy(&f,&mapped_root,&mapped).await?;
        std::mem::swap(&mut mapped.password_only.acr,&mut mapped.password_plus_totp.acr);
        assert!(select_under_policy(&f,&mapped_root,&mapped).await.is_err());
        let mut tx = f.pool.begin().await?;
        assert!(!selected::is_current(&mut tx,&retained,&mapped_root,&mapped_root.ceiling.binding,130,&mapped,&Default::default()).await?);
        tx.rollback().await?;
        retained.validate_history_binding(&mapped_root,&mapped_root.ceiling.binding,120)?;
        for change in [0, 1, 2] {
            let mut strict = policy.clone();
            match change {
                0 => {
                    strict.password_only.acr = Some("urn:test:acr:pwd".into());
                    strict.password_plus_totp.enabled = true;
                    strict.password_plus_totp.acr = Some("urn:test:acr:totp".into());
                    strict.minimum_profile = Some(LocalAuthProfile::PasswordPlusTotp);
                }
                1 => {
                    strict.password_only.enabled = false;
                    strict.passkey_uv.enabled = true;
                    strict.passkey_uv.acr = Some("urn:test:acr:passkey".into());
                    strict.require_phishing_resistant = true;
                }
                _ => {
                    strict.password_only.enabled = false;
                    strict.password_plus_totp.enabled = true;
                    strict.password_plus_totp.acr = Some("urn:test:acr:totp".into());
                }
            }
            assert!(strict.validate(&["urn:test:acr:pwd".into(), "urn:test:acr:totp".into(), "urn:test:acr:passkey".into()]).is_ok());
            let mut tx = f.pool.begin().await?;
            assert!(!selected::is_current(&mut tx, &selected, &root, &root.ceiling.binding, 130, &strict, &Default::default()).await?);
            assert!(selected::is_current(&mut tx, &upstream_selected, &upstream, &upstream.ceiling.binding, 130, &strict, &Default::default()).await?);
            tx.rollback().await?;
            assert!(select_under_policy(&f, &root, &strict).await.is_err());
            assert!(consent::capture_with_local(&f, &consent::request(&f), Some(&local), &strict).await.is_err());
            // Policy affects live authority, not structural historical custody.
            selected.validate_history_binding(&root, &root.ceiling.binding, 120)?;
        }
        assert!(current(&f, &root, &selected, 130).await?);
        assert_eq!(before, serde_json::to_value((&root, &selected))?);
        Ok(())
    }).await;
    f.cleanup(result).await
}
