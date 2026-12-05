use super::*;
use crate::contact_primitives::verification;
use crate::local_credentials::{authenticate_local_user, hash_password, FreshLocalAuthentication};
use crate::web::management::initialization::InitializationOutput;

pub(super) async fn issue(
    admin: &sqlx::PgPool,
    initialized: &InitializationOutput,
    encryption: Encryption,
    fixture: &Path,
) -> Result<()> {
    let environment = initialized.environment_id;
    let configuration = initialized.configuration_version_id;
    let digest = crate::subject_ownership::history::sha256_hex(
        super::super::delivery_setup::credential().as_bytes(),
    );
    let settings = serde_json::json!({
        "contactVerification": {
            "version":1, "environmentId":environment, "authentication":"local_password", "proofTtlSeconds":600
        },
        "environmentNotificationDelivery": {
            "environmentId":environment, "channel":{
                "endpoint":"https://delivery.example.test/envelopes",
                "credentialSha256":digest, "encryption":encryption
            }
        }
    });
    let user = Uuid::new_v4();
    let password = Zeroizing::new(Uuid::new_v4().to_string());
    let hash = Zeroizing::new(
        hash_password(&password).map_err(|_| anyhow::anyhow!("fixture password hash"))?,
    );
    let mut tx = admin.begin().await?;
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=configuration_document || $1 WHERE id=$2")
        .bind(settings).bind(configuration).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(environment)
    .bind(user.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(hash.as_str()).execute(&mut *tx).await?;
    tx.commit().await?;

    let operation = Uuid::new_v4();
    let request = serde_json::json!({"user":user,"operation":operation,
        "replacement_operation":Uuid::new_v4(),"password":password.as_str()});
    private_file(
        &fixture.with_file_name("notification-contact.json"),
        &Zeroizing::new(serde_json::to_vec(&request)?),
    )?;
    exercise_request(user, password, operation, None, false).await
}

async fn exercise_request(
    user: Uuid,
    password: Zeroizing<String>,
    operation: Uuid,
    proof: Option<Zeroizing<String>>,
    replacement: bool,
) -> Result<()> {
    let (runtime, dispatcher) = Prepared::from_environment().await?.build().await?;
    let pool = runtime.state.db_pool.clone();
    let issuer = runtime.state.issuer.clone();
    let result = dispatcher.start(CapacityClass::Ordinary, move || async move {
        let authority = authenticate_local_user(&pool, &issuer, &user.to_string(), &password)
            .await?
            .ok_or_else(|| anyhow::anyhow!("fixture local authentication"))?
            .authority;
        let fresh = FreshLocalAuthentication::verify(&pool, &authority, &password)
            .await?
            .ok_or_else(|| anyhow::anyhow!("fixture password confirmation"))?;
        if let Some(proof) = proof {
            let confirmed = verification::complete_change(&pool, &fresh, operation, &proof).await?;
            anyhow::ensure!(
                confirmed.revision == if replacement { 2 } else { 1 },
                "unexpected contact revision"
            );
        } else {
            let address = if replacement {
                "Next@Example.TEST"
            } else {
                "Donor@Example.TEST"
            };
            let challenge = verification::begin_change(&pool, &fresh, address, operation).await?;
            anyhow::ensure!(challenge.id == operation);
        }
        Ok::<_, anyhow::Error>(())
    });
    let result = match result {
        Ok(work) => work.result().await,
        Err(error) => Err(error),
    };
    dispatcher.deployment().close().await;
    crate::organizations::lifecycle::close_pool(&runtime.state.db_pool).await;
    result??;
    Ok(())
}

#[test]
#[ignore = "requires a real rendered proof from the Environment-scoped reference adapter"]
fn notification_confirm_current_environment_contact() -> Result<()> {
    contact_fixture_operation(false, true)
}

#[test]
#[ignore = "requires previously verified contact in the running Environment delivery fixture"]
fn notification_begin_replacement_contact() -> Result<()> {
    contact_fixture_operation(true, false)
}

#[test]
#[ignore = "requires a rendered replacement proof from the reference adapter"]
fn notification_confirm_replacement_contact() -> Result<()> {
    contact_fixture_operation(true, true)
}

fn contact_fixture_operation(replacement: bool, confirm: bool) -> Result<()> {
    with_environment(tokio::runtime::Builder::new_current_thread(), || async {
        crate::install_rustls_crypto_provider();
        #[derive(serde::Deserialize)]
        struct Account {
            user: Uuid,
            password: String,
            operation: Uuid,
            replacement_operation: Uuid,
        }
        let path = PathBuf::from(std::env::var("AEGAEON_TEST_ORGANIZATION_STARTUP_FIXTURE")?);
        let account: Account = serde_json::from_slice(&Zeroizing::new(std::fs::read(
            path.with_file_name("notification-contact.json"),
        )?))?;
        let proof = if confirm {
            Some(Zeroizing::new(std::fs::read_to_string(
                path.with_file_name("notification-code"),
            )?))
        } else {
            None
        };
        exercise_request(
            account.user,
            Zeroizing::new(account.password),
            if replacement {
                account.replacement_operation
            } else {
                account.operation
            },
            proof,
            replacement,
        )
        .await
    })
}
