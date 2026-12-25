//! Offline metadata decisions. Only the verifier can establish the provenance
//! of the inputs. A status scoped to an unknown version or key is applicable.
pub type Aaguid = [u8; 16];

#[derive(Clone, Copy)]
pub struct Models<'a> {
    pub allow: &'a [Aaguid],
    pub deny: &'a [Aaguid],
}

impl Models<'_> {
    pub fn allows(&self, id: &Aaguid) -> bool {
        !self.deny.contains(id) && self.allow.contains(id)
    }
}

/// Beginning of a Gregorian UTC day. No timezone conversion or rounding.
/// Pre-epoch effective reports remain applicable.
pub fn midnight(date: &str) -> Option<i64> {
    let b: &[u8; 10] = date.as_bytes().try_into().ok()?;
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    fn digit(b: u8) -> Option<i64> {
        b.is_ascii_digit().then(|| i64::from(b - b'0'))
    }
    let year = 1000 * digit(b[0])? + 100 * digit(b[1])? + 10 * digit(b[2])? + digit(b[3])?;
    let month = 10 * digit(b[5])? + digit(b[6])?;
    let day = 10 * digit(b[8])? + digit(b[9])?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year == 0 || !(1..=days).contains(&day) {
        return None;
    }
    // March-based year, with leap day at the end.
    let y = year - i64::from(month <= 2);
    let m = if month <= 2 { month + 9 } else { month - 3 };
    Some((365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719468) * 86400)
}

pub fn current(serial: u64, previous: u64, next_update: i64, now: i64) -> bool {
    serial > previous && now < next_update
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Revoked,
    VerificationBypass,
    AttestationCompromise,
    RemoteCompromise,
    PhysicalCompromise,
    Certification,
    Update,
    NotCertified,
}

impl Status {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "REVOKED" => Self::Revoked,
            "USER_VERIFICATION_BYPASS" => Self::VerificationBypass,
            "ATTESTATION_KEY_COMPROMISE" => Self::AttestationCompromise,
            "USER_KEY_REMOTE_COMPROMISE" => Self::RemoteCompromise,
            "USER_KEY_PHYSICAL_COMPROMISE" => Self::PhysicalCompromise,
            "FIDO_CERTIFIED"
            | "FIDO_CERTIFIED_L1"
            | "FIDO_CERTIFIED_L1plus"
            | "FIDO_CERTIFIED_L2"
            | "FIDO_CERTIFIED_L2plus"
            | "FIDO_CERTIFIED_L3"
            | "FIDO_CERTIFIED_L3plus" => Self::Certification,
            "UPDATE_AVAILABLE" => Self::Update,
            "NOT_FIDO_CERTIFIED" | "SELF_ASSERTION_SUBMITTED" => Self::NotCertified,
            _ => return None,
        })
    }

    pub fn blocks(self, effective: i64, now: i64) -> bool {
        effective <= now
            && !matches!(
                self,
                Self::Certification | Self::Update | Self::NotCertified
            )
    }
}

/// Pure necessary conditions, never an attestation receipt.
pub fn hardware_allowed(
    direct: bool,
    verified_full: bool,
    matches_model: bool,
    backup_eligible: bool,
    hardware_protected: bool,
    non_exportable: bool,
    current_metadata: bool,
) -> bool {
    direct
        && verified_full
        && matches_model
        && !backup_eligible
        && hardware_protected
        && non_exportable
        && current_metadata
}
