//! Candidate time steps for one TOTP enrollment. The caller verifies the MAC
//! and persists the accepted step atomically with the authentication decision.
use super::LocalAuthError;

pub const TOTP_PERIOD_SECS: i64 = 30;

/// Computes the eligible `±1` 30-second time steps strictly greater than `last_accepted_step`.
///
/// Overflow-free across the entire `i64` domain (`now < 0` rejected; `i64::MAX` handled cleanly).
pub fn eligible_totp_steps(
    now_unix_secs: i64,
    last_accepted_step: Option<i64>,
) -> Result<[Option<i64>; 3], LocalAuthError> {
    if now_unix_secs < 0 || last_accepted_step.is_some_and(|last| last < 0) {
        return Err(LocalAuthError::InvalidTime);
    }
    let current = now_unix_secs / TOTP_PERIOD_SECS;
    let prev = if current > 0 { Some(current - 1) } else { None };
    let next = current.checked_add(1);

    let filter = |candidate: Option<i64>| -> Option<i64> {
        match (candidate, last_accepted_step) {
            (Some(step), Some(last)) if step > last => Some(step),
            (Some(step), None) => Some(step),
            _ => None,
        }
    };

    Ok([filter(prev), filter(Some(current)), filter(next)])
}
