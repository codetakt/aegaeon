//! WebAuthn presence, verification and backup flags from authenticatorData.
use super::LocalAuthError;

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupState {
    pub eligible: bool,
    pub backed_up: bool,
}

/// `stored_eligible` is absent at registration and fixed for subsequent assertions.
/// These flags alone provide no evidence of hardware key protection.
pub const fn check_flags(
    raw: u8,
    require_uv: bool,
    stored_eligible: Option<bool>,
) -> Result<BackupState, LocalAuthError> {
    let eligible = raw & BE != 0;
    let backed_up = raw & BS != 0;
    if backed_up && !eligible {
        return Err(LocalAuthError::InvalidBackupState);
    }
    if raw & UP == 0 {
        return Err(LocalAuthError::UserPresenceRequired);
    }
    if require_uv && raw & UV == 0 {
        return Err(LocalAuthError::UserVerificationRequired);
    }
    if let Some(previous) = stored_eligible {
        if previous != eligible {
            return Err(LocalAuthError::BackupEligibilityMutated);
        }
    }
    Ok(BackupState {
        eligible,
        backed_up,
    })
}
