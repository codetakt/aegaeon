//! Local authenticator state checks. Callers verify the ceremony and persist
//! an accepted transition against the same credential or factor version.
pub mod challenge;
pub mod counter;
pub mod flags;
pub mod totp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAuthError {
    CounterExhausted,
    CounterDidNotAdvance,
    UserPresenceRequired,
    UserVerificationRequired,
    InvalidBackupState,
    BackupEligibilityMutated,
    InvalidTime,
}
#[cfg(test)]
mod tests;
