//! Pure `u32` WebAuthn `signCount` transition semantics.
//!
//! Guarantees:
//! - Registration rejects `u32::MAX` (`CounterExhausted`).
//! - Authentication allows `0 -> 0` (authenticators without signature counters).
//! - Non-zero stored counters require strict monotonic increase (`observed > stored`).
//! - Reaching `u32::MAX` is distinguished from suspected cloning (`CounterExhausted`
//!   vs `CounterDidNotAdvance`) and never wraps or saturates.

use super::LocalAuthError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterTransition {
    UnchangedZero,
    Advanced(u32),
}

/// Validates an authenticator's initial `signCount` during registration.
pub const fn validate_registration_counter(initial: u32) -> Result<u32, LocalAuthError> {
    if initial == u32::MAX {
        return Err(LocalAuthError::CounterExhausted);
    }
    Ok(initial)
}

/// Evaluates a proposed `signCount` update during authentication.
pub const fn evaluate_counter_transition(
    stored: u32,
    observed: u32,
) -> Result<CounterTransition, LocalAuthError> {
    if stored == u32::MAX || observed == u32::MAX {
        return Err(LocalAuthError::CounterExhausted);
    }
    if stored == 0 && observed == 0 {
        return Ok(CounterTransition::UnchangedZero);
    }
    if observed > stored {
        return Ok(CounterTransition::Advanced(observed));
    }
    Err(LocalAuthError::CounterDidNotAdvance)
}
