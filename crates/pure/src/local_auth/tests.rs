use super::counter::{
    evaluate_counter_transition, validate_registration_counter, CounterTransition,
};
use super::flags::{check_flags, BackupState};
use super::totp::eligible_totp_steps;
use super::LocalAuthError;

#[test]
fn counter_distinguishes_zero_nonincreasing_counter_and_u32_max_exhaustion() {
    assert_eq!(validate_registration_counter(0), Ok(0));
    assert_eq!(
        validate_registration_counter(u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
    assert_eq!(
        evaluate_counter_transition(0, 0),
        Ok(CounterTransition::UnchangedZero)
    );
    assert_eq!(
        evaluate_counter_transition(0, 1),
        Ok(CounterTransition::Advanced(1))
    );
    assert_eq!(
        evaluate_counter_transition(5, 5),
        Err(LocalAuthError::CounterDidNotAdvance)
    );
    assert_eq!(
        evaluate_counter_transition(5, 4),
        Err(LocalAuthError::CounterDidNotAdvance)
    );
    assert_eq!(
        evaluate_counter_transition(u32::MAX - 1, u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
    assert_eq!(
        evaluate_counter_transition(u32::MAX, u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
}

#[test]
fn presence_verification_and_backup_state_are_independent() {
    assert_eq!(
        check_flags(0x04, true, None),
        Err(LocalAuthError::UserPresenceRequired)
    );
    assert_eq!(
        check_flags(0x01, true, None),
        Err(LocalAuthError::UserVerificationRequired)
    );
    assert_eq!(
        check_flags(0x15, true, None),
        Err(LocalAuthError::InvalidBackupState)
    );
    assert_eq!(
        check_flags(0x0d, true, Some(false)),
        Err(LocalAuthError::BackupEligibilityMutated)
    );
    assert_eq!(
        check_flags(0x1d, true, Some(true)),
        Ok(BackupState {
            eligible: true,
            backed_up: true
        })
    );
    assert_eq!(
        check_flags(0x0d, true, Some(true)),
        Ok(BackupState {
            eligible: true,
            backed_up: false
        })
    );
}

#[test]
fn totp_window_preserves_replay_floor_at_epoch_and_clock_boundaries() {
    assert_eq!(
        eligible_totp_steps(-1, None),
        Err(LocalAuthError::InvalidTime)
    );
    assert_eq!(
        eligible_totp_steps(0, Some(-1)),
        Err(LocalAuthError::InvalidTime)
    );
    assert_eq!(eligible_totp_steps(0, None), Ok([None, Some(0), Some(1)]));
    assert_eq!(eligible_totp_steps(29, Some(0)), Ok([None, None, Some(1)]));
    assert_eq!(eligible_totp_steps(30, Some(1)), Ok([None, None, Some(2)]));
    assert_eq!(eligible_totp_steps(0, Some(2)), Ok([None; 3]));
    let current = i64::MAX / 30;
    assert_eq!(
        eligible_totp_steps(i64::MAX, None),
        Ok([Some(current - 1), Some(current), Some(current + 1)])
    );
}
