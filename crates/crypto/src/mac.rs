//! HMAC operations and TOTP seed policies.
//!
//! Centralizes `hmac` crate usage.

use hmac::{digest::FixedOutput, Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// HMAC-SHA256 key for signing and verification.
pub struct HmacSha256Key {
    key: Zeroizing<Vec<u8>>,
}

impl HmacSha256Key {
    /// Create a new HMAC key from raw bytes.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut owned = Zeroizing::new(Vec::with_capacity(key.len()));
        owned.extend_from_slice(key);
        Self { key: owned }
    }

    /// Compute HMAC-SHA256 tag, returning 32 raw bytes.
    ///
    /// # Panics
    ///
    /// Panics only if the HMAC backend unexpectedly rejects the key length.
    #[allow(clippy::expect_used)]
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut output = self.sign_guarded(message);
        // This public API transfers the output allocation to its caller.
        std::mem::take(&mut *output)
    }

    // DRBG output is secret material. Allocate its guard before the provider
    // writes it, rather than copying an unguarded returned tag into a Vec.
    // Provider-internal HMAC/SHA state is outside this owned-buffer contract.
    #[allow(clippy::expect_used)]
    pub(crate) fn sign_guarded(&self, message: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC can take key of any size");
        mac.update(message);
        let mut output = Zeroizing::new(vec![0u8; 32]);
        FixedOutput::finalize_into(mac, output.as_mut_slice().into());
        output
    }

    /// Verify an HMAC-SHA256 tag.
    ///
    /// # Panics
    ///
    /// Panics only if the HMAC backend unexpectedly rejects the key length.
    #[allow(clippy::expect_used)]
    #[must_use]
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC can take key of any size");
        mac.update(message);
        mac.verify_slice(tag).is_ok()
    }
}

/// Compatibility must be authorized separately for each configured environment.
/// Default construction grants no SHA-1 capability.
#[derive(Default)]
pub struct TotpCompatibility {
    enabled: bool,
}

impl TotpCompatibility {
    #[must_use]
    pub const fn from_policy(environment_opt_in: bool, contract_confirmed: bool) -> Self {
        Self {
            enabled: environment_opt_in && contract_confirmed,
        }
    }
}

/// Legacy TOTP seed. The guard covers owned seed bytes, not provider internals.
pub struct HmacSha1CompatKey(Zeroizing<Vec<u8>>);

impl HmacSha1CompatKey {
    #[must_use]
    pub fn new(seed: &[u8], policy: &TotpCompatibility) -> Option<Self> {
        (policy.enabled && seed.len() >= 20).then(|| Self(Zeroizing::new(seed.to_vec())))
    }

    fn key(&self) -> ring::hmac::Key {
        ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0)
    }

    #[must_use]
    pub fn tag(&self, step: u64) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            ring::hmac::sign(&self.key(), &step.to_be_bytes())
                .as_ref()
                .to_vec(),
        )
    }

    #[must_use]
    pub fn verify(&self, step: u64, tag: &[u8]) -> bool {
        ring::hmac::verify(&self.key(), &step.to_be_bytes(), tag).is_ok()
    }
}

/// TOTP defaults to SHA-256. Keep arbitrary-length keys for other HMAC uses
/// outside this constructor and never silently fall back to a weaker profile.
pub struct TotpKey(HmacSha256Key);

impl TotpKey {
    #[must_use]
    pub fn new(seed: &[u8]) -> Option<Self> {
        (seed.len() >= 32).then(|| Self(HmacSha256Key::new(seed)))
    }

    #[must_use]
    pub fn tag(&self, step: u64) -> Zeroizing<Vec<u8>> {
        self.0.sign_guarded(&step.to_be_bytes())
    }

    #[must_use]
    pub fn verify(&self, step: u64, tag: &[u8]) -> bool {
        self.0.verify(&step.to_be_bytes(), tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let key = HmacSha256Key::new(b"secret-key");
        let tag = key.sign(b"message");
        assert_eq!(tag.len(), 32);
        assert!(key.verify(b"message", &tag));
    }

    #[test]
    fn verify_rejects_bad_tag() {
        let key = HmacSha256Key::new(b"secret-key");
        assert!(!key.verify(b"message", b"bad-tag"));
    }

    #[test]
    fn guarded_output_and_public_transfer_match_rfc4231() {
        let key = HmacSha256Key::new(&[0x0b; 20]);
        let guarded = key.sign_guarded(b"Hi There");
        let expected = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(guarded.as_slice(), expected);
        assert_eq!(key.sign(b"Hi There"), expected);
        assert!(key.verify(b"Hi There", &guarded));
    }

    #[test]
    fn totp_seed_profiles_and_rfc6238_at_59_seconds() {
        let seed = b"12345678901234567890";
        assert!(TotpKey::new(seed).is_none());
        for policy in [
            TotpCompatibility::default(),
            TotpCompatibility::from_policy(true, false),
            TotpCompatibility::from_policy(false, true),
        ] {
            assert!(HmacSha1CompatKey::new(seed, &policy).is_none());
        }
        let policy = TotpCompatibility::from_policy(true, true);
        assert!(HmacSha1CompatKey::new(&seed[1..], &policy).is_none());
        let compat = HmacSha1CompatKey::new(seed, &policy).unwrap();
        let normal = TotpKey::new(b"12345678901234567890123456789012").unwrap();
        fn truncate(mac: &[u8]) -> u32 {
            let i = usize::from(mac[mac.len() - 1] & 15);
            (u32::from_be_bytes(mac[i..i + 4].try_into().unwrap()) & 0x7fff_ffff) % 100_000_000
        }
        assert_eq!(truncate(&compat.tag(1)), 94287082);
        assert_eq!(truncate(&normal.tag(1)), 46119246);
        assert!(compat.verify(1, &compat.tag(1)));
        assert!(normal.verify(1, &normal.tag(1)));
        assert!(!compat.verify(2, &compat.tag(1)));
        assert!(!normal.verify(2, &normal.tag(1)));
    }
}
