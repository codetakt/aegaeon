use super::*;
use crate::web::test_support::native_dpop;

async fn check_proof_storage(state: &mut AppState) -> TestResult {
    native_dpop::install(state)?;
    let material = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("client_secret_basic:{SECRET}"))
    );
    for (client, auth) in [
        ("client_secret_basic", Some(basic.as_str())),
        ("none", None),
    ] {
        for (header, parameter) in [(false, false), (false, true), (true, false), (true, true)] {
            let proof = native_dpop::proof(
                state,
                &material,
                json!({"htu": format!("{}/par", state.issuer)}),
            )?;
            let key =
                crate::util::compute_dpop_jkt_from_proof(&proof).ok_or("test key thumbprint")?;
            let mut extra = vec![
                ("authenticated_dpop_jkt", key.as_str()),
                ("client_authenticated", "true"),
            ];
            if parameter {
                extra.push(("dpop_jkt", &key));
            }
            let (status, body) = send_with_proof(
                state,
                client,
                auth,
                &extra,
                header.then_some(proof.as_str()),
            )
            .await?;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let uri = body["request_uri"].as_str().ok_or("missing request URI")?;
            let store = &state.protocol.par_store;
            let reservation = store
                .clone()
                .reserve_request_for_client_async(uri.to_owned(), client.to_owned())
                .await
                .map_err(|e| format!("{e:?}"))?;
            let resumed = store
                .clone()
                .resume_request_for_client_async(
                    uri.to_owned(),
                    client.to_owned(),
                    reservation.continuation.clone(),
                )
                .await
                .map_err(|e| format!("{e:?}"))?;
            for request in [&reservation.request, &resumed] {
                assert_eq!(
                    request.dpop_jkt.as_ref().map(|k| k.as_str()),
                    (header || parameter).then_some(key.as_str())
                );
                assert_eq!(
                    request.authenticated_dpop_jkt.as_ref().map(|k| k.as_str()),
                    (header && auth.is_some()).then_some(key.as_str())
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and shared Redis"]
async fn shared_redis_par_remembers_authenticated_proof_on_reservation_and_resume() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("test database required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let mut state = fixture(&pool, &env).await?;
        check_proof_storage(&mut state).await
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL and shared Redis for proof replay"]
async fn shared_redis_pg_par_remembers_authenticated_proof_on_reservation_and_resume() -> TestResult
{
    let pool = test_pg_pool().await?.ok_or("test database required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let mut state = super::postgres_storage::postgres_state(&pool, &env).await?;
        check_proof_storage(&mut state).await
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}
