//! Deterministic revocation interleavings at the actual publication boundary.
use super::*;
use crate::local_credentials::factors::{AccountFactors, FactorKind, TotpAttempt, TotpPolicy};
use crate::web::local_totp::{combine, complete, pending::Purpose, TotpKeys};
use std::num::NonZeroU32;

async fn publication_after_revocation(rotate_password_axis: bool) -> TestResult {
    let (state, pool, user, subject) = fixture().await?;
    let mut browser = Browser::default();
    let manage = start_management(&state, &mut browser, &subject).await?;
    let (seed, floor) = enroll(&state, &pool, user, &mut browser, manage).await?;
    let manage = lifecycle::manage_enrolled(&state, &mut browser, &subject).await?;
    assert_eq!(manage.status, StatusCode::OK);
    let mut pending = pending_from_browser(&state, &browser)?;
    let expected = pending.expected.ok_or("factor incarnation")?;
    let keys = state.device.totp_keys.as_deref().ok_or("keys")?;
    let (active, previous) = keys.wrapping();
    let policy = TotpPolicy {
        skew_steps: 1,
        wrapping_keys: TotpKeys::ring(active, &previous),
        compatibility: aegaeon_crypto::mac::TotpCompatibility::from_policy(false, false),
        max_failures: NonZeroU32::new(5).ok_or("limit")?,
        lockout_seconds: NonZeroU32::new(900).ok_or("duration")?,
    };
    let now = crate::web::now_epoch_secs()?;
    let digits = code(&seed, (floor + 1).max(now / 30))?;
    let factors = AccountFactors::new(pool.clone(), pending.password.environment_id(), user);
    // Verification has actually committed before the competing revocation.
    let factor = factors
        .verify_totp_authorized(
            TotpAttempt {
                now: i64::try_from(now)?,
                code: digits.as_bytes(),
                policy: &policy,
            },
            &pending.password,
            pending.primary_time,
            crate::local_credentials::factors::Incarnation {
                id: expected.0,
                revision: expected.1,
            },
        )
        .await?;
    let valid = combine(&pending.password, factor)?;
    if rotate_password_axis {
        let hash = crate::local_credentials::hash_password(&Uuid::new_v4().to_string())?;
        sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2,updated_at=clock_timestamp() WHERE end_user_id=$1")
            .bind(user).bind(hash).execute(&pool).await?;
    } else {
        factors
            .revoke(FactorKind::Totp, factor, i64::try_from(now)?)
            .await?;
    }
    pending.purpose = Purpose::SignIn;
    pending.original_csrf = Uuid::new_v4().to_string();
    pending.requested_acr = Some(TOTP_ACR.into());
    let response = complete(&state, &HeaderMap::new(), pending, factor).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v
            .to_str()
            .is_ok_and(|s| s.starts_with("aegaeon_auth_session="))));
    assert!(state
        .browser_auth
        .auth_sessions
        .try_list_for_user_async(subject.clone())
        .await?
        .is_empty());
    // Call the same public production store directly as a second oracle.
    assert!(state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            subject,
            AuthSessionTimes::local(now),
            SessionAuthentication {
                local: Some(valid),
                acr: Some(TOTP_ACR.into()),
                ..Default::default()
            }
        )
        .await
        .is_err());
    pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_publication_refuses_revoked_factor_after_verified_commit(
) -> TestResult {
    publication_after_revocation(false).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_native_totp_publication_refuses_password_rotation_after_verified_commit(
) -> TestResult {
    publication_after_revocation(true).await
}
