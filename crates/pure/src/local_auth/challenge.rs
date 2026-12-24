//! WebAuthn challenge lifetime and finish binding. The adapter supplies a fresh
//! 32-byte CSPRNG challenge, canonical RP configuration and a trusted clock.
//! An eligible finish still needs signature or attestation verification.

use std::num::NonZeroU128;

const MIN_TTL: i64 = 120;
const MAX_TTL: i64 = 300;

/// Unix seconds. Never truncate a requested lifetime at the clock limit.
#[must_use]
pub fn challenge_deadline(issued_at: i64, ttl: i64) -> Option<i64> {
    if issued_at < 0 || !(MIN_TTL..=MAX_TTL).contains(&ttl) {
        return None;
    }
    issued_at.checked_add(ttl)
}

/// Server-side identifiers recovered from the authenticated browser transaction.
/// These are full identifiers, not truncated hashes of browser input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Transaction {
    pub environment: NonZeroU128,
    pub browser: NonZeroU128,
}

/// Only username-free sign-in may start without a known account. Verification
/// must still match the credential owner and returned user handle in that case.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    DiscoverableSignIn,
    AccountSignIn {
        account: NonZeroU128,
    },
    Enrollment {
        account: NonZeroU128,
        session: NonZeroU128,
    },
    SecondFactor {
        account: NonZeroU128,
        primary: NonZeroU128,
    },
    StepUp {
        account: NonZeroU128,
        challenge: NonZeroU128,
    },
    RecoveryEnrollment {
        account: NonZeroU128,
        permit: NonZeroU128,
    },
}

impl Purpose {
    pub(super) fn client_data_type(self) -> &'static str {
        match self {
            Self::Enrollment { .. } | Self::RecoveryEnrollment { .. } => "webauthn.create",
            Self::DiscoverableSignIn
            | Self::AccountSignIn { .. }
            | Self::SecondFactor { .. }
            | Self::StepUp { .. } => "webauthn.get",
        }
    }
}

/// Exact configured hostname and HTTPS origin, including non-default port.
/// URL validation and separation from the management RP belong to configuration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub purpose: Purpose,
}

impl Binding<'_> {
    // The issuer adapter provides the canonical DNS hostname and serialized
    // HTTPS origin. Check their relationship again before using stored state.
    pub(super) fn consistent(self) -> bool {
        let Some(authority) = self.origin.strip_prefix("https://") else {
            return false;
        };
        if !canonical_host(self.rp_id) {
            return false;
        }
        // Require the exact issuer hostname. A parent-domain RP could share
        // credential scope with the separate management RP (#315).
        match authority.strip_prefix(self.rp_id) {
            Some("") => true,
            Some(suffix) => suffix.strip_prefix(':').is_some_and(|port| {
                !port.starts_with(['+', '0'])
                    && port.parse::<u16>().is_ok_and(|n| n != 0 && n != 443)
            }),
            None => false,
        }
    }
}

/// Persisted inputs. A restore or a stale writer can supply an invalid window,
/// so claim validates both endpoints even when issuance used challenge_deadline.
pub struct Challenge<'a> {
    pub transaction: Transaction,
    pub binding: Binding<'a>,
    pub bytes: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
    pub consumed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError {
    ForeignTransaction,
    AlreadyConsumed,
    InvalidWindow,
    OutsideWindow,
}

/// A single attempt to match the challenge. No session or authentication
/// authority is produced by this type.
#[must_use]
pub struct Claimed<'a> {
    binding: Binding<'a>,
    bytes: [u8; 32],
}

impl<'a> Challenge<'a> {
    /// The adapter supplies independent randomness for each issuance.
    #[must_use]
    pub fn issue(
        transaction: Transaction,
        binding: Binding<'a>,
        bytes: [u8; 32],
        issued_at: i64,
        ttl: i64,
    ) -> Option<Self> {
        if !binding.consistent() {
            return None;
        }
        Some(Self {
            transaction,
            binding,
            bytes,
            issued_at,
            expires_at: challenge_deadline(issued_at, ttl)?,
            consumed: false,
        })
    }

    /// Claim before parsing the finish body. Persist the transition atomically
    /// for the identified transaction, including on parse or verification error.
    /// A local transition alone cannot arbitrate competing replicas.
    pub fn claim(&mut self, transaction: Transaction, now: i64) -> Result<Claimed<'a>, ClaimError> {
        if self.transaction != transaction {
            return Err(ClaimError::ForeignTransaction);
        }
        if self.consumed {
            return Err(ClaimError::AlreadyConsumed);
        }
        self.consumed = true;
        let ttl = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(ClaimError::InvalidWindow)?;
        if challenge_deadline(self.issued_at, ttl) != Some(self.expires_at) {
            return Err(ClaimError::InvalidWindow);
        }
        if now < self.issued_at || now >= self.expires_at {
            return Err(ClaimError::OutsideWindow);
        }
        Ok(Claimed {
            binding: self.binding,
            bytes: self.bytes,
        })
    }
}

/// Fields from a strictly decoded clientDataJSON. The verifier must retain
/// the original signed bytes. No canonicalization of the origin is performed.
pub struct ClientData<'a> {
    pub ceremony_type: &'a str,
    pub origin: &'a str,
    pub cross_origin: bool,
    pub top_origin: Option<&'a str>,
    pub challenge: &'a [u8],
}

impl Claimed<'_> {
    /// Use the live server-side binding, never a purpose chosen by the client.
    /// Consuming self also prevents retrying a failed match with different data.
    #[must_use]
    pub fn matches(self, current: Binding<'_>, data: &ClientData<'_>) -> bool {
        current.consistent()
            && current == self.binding
            && !data.cross_origin
            && data.top_origin.is_none()
            && data.ceremony_type == current.purpose.client_data_type()
            && data.origin == current.origin
            && super::equal32(data.challenge, &self.bytes)
    }
}

fn canonical_host(host: &str) -> bool {
    if host.len() > 253 {
        return false;
    }
    let mut last = &[][..];
    for label in host.as_bytes().split(|&b| b == b'.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
        last = label;
    }
    // Reject numeric final labels, including hexadecimal IPv4 forms.
    if last.iter().all(u8::is_ascii_digit)
        || last
            .strip_prefix(b"0x")
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    {
        return false;
    }
    true
}

/// Callers supply IDNA-validated, lower-case ASCII names, without a final
/// dot. Treat malformed host syntax as a conflict. Only a full DNS label
/// boundary can extend the scope of a parent RP to the other host.
#[must_use]
pub fn rp_ids_overlap(a: &str, b: &str) -> bool {
    fn child(name: &str, parent: &str) -> bool {
        name.strip_suffix(parent)
            .is_some_and(|left| left.ends_with('.'))
    }
    !canonical_host(a) || !canonical_host(b) || a == b || child(a, b) || child(b, a)
}
