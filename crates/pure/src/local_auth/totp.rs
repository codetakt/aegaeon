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

/// RFC 4226 dynamic truncation for a provider's SHA-1 or SHA-256 HMAC.
/// The calling policy selects the provider and the eligible time steps.
#[must_use]
pub fn truncate_six(mac: &[u8]) -> Option<u32> {
    if !matches!(mac.len(), 20 | 32) {
        return None;
    }
    let offset = usize::from(mac.last()? & 0x0f);
    let word = u32::from_be_bytes(mac.get(offset..offset + 4)?.try_into().ok()?);
    Some((word & 0x7fff_ffff) % 1_000_000)
}

/// Compare exactly six ASCII digits, including leading zeros. Visit every
/// digit regardless of mismatches. The length is public.
#[must_use]
pub fn code_matches(mut expected: u32, supplied: &[u8]) -> bool {
    let Ok(digits) = <&[u8; 6]>::try_from(supplied) else {
        return false;
    };
    let mut difference = 0u8;
    for &byte in digits.iter().rev() {
        let digit = b'0' + (expected % 10) as u8;
        difference |= digit ^ byte;
        difference |= u8::from(!byte.is_ascii_digit());
        expected /= 10;
    }
    (expected == 0) & (difference == 0)
}
