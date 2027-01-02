//! Local authenticator state checks. Callers verify the ceremony and persist
//! an accepted transition against the same credential or factor version.
pub mod attestation;
pub mod auth_data;
pub mod authority;
mod cbor;
pub mod challenge;
pub mod client_data;
pub mod continuation;
pub mod cose;
pub mod counter;
pub mod flags;
pub mod mds;
pub mod policy;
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

fn equal32(actual: &[u8], expected: &[u8; 32]) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected)
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b))
            == 0
}

#[cfg(test)]
mod wire_tests;
