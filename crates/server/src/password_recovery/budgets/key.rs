use super::SLOTS;
use aegaeon_crypto::hash::sha256_digest;
use aws_lc_rs::hmac;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Distinct private random key. Persist it securely across process restarts;
/// changing it is refused once this Environment has consumed a budget.
pub struct BudgetKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for BudgetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetKey").finish_non_exhaustive()
    }
}

impl BudgetKey {
    #[must_use]
    pub fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn pin(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.digest()
            .into_iter()
            .flat_map(|byte| {
                [
                    char::from(HEX[usize::from(byte >> 4)]),
                    char::from(HEX[usize::from(byte & 15)]),
                ]
            })
            .collect()
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        sha256_digest(self.0.as_ref())
    }

    fn tag(&self, environment: Uuid, purpose: &[u8], value: &[u8]) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.0.as_ref());
        let mut context = hmac::Context::with_key(&key);
        context.update(b"aegaeon-password-recovery-budget-v1\0");
        context.update(environment.as_bytes());
        context.update(purpose);
        context.update(b"\0");
        context.update(value);
        context.sign()
    }

    pub(super) fn slot(&self, environment: Uuid, purpose: &[u8], value: &[u8]) -> [u8; 32] {
        let tag = self.tag(environment, purpose, value);
        let slot = u16::from_be_bytes([tag.as_ref()[0], tag.as_ref()[1]]) % SLOTS;
        // Store only a fixed slot identity, not the address/IP or its full HMAC.
        sha256_digest(&slot.to_be_bytes())
    }

    pub(super) fn account(&self, environment: Uuid, user: Uuid) -> [u8; 32] {
        sha256_digest(self.tag(environment, b"account", user.as_bytes()).as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn attacker_inputs_cannot_create_more_than_the_fixed_slot_inventory() {
        let key = BudgetKey::new(Zeroizing::new([9; 32]));
        let environment = Uuid::from_u128(1);
        let slots: BTreeSet<_> = (0..20_000)
            .map(|i| {
                key.slot(
                    environment,
                    b"address",
                    format!("address{i}@example.test").as_bytes(),
                )
            })
            .collect();
        assert!(slots.len() <= usize::from(SLOTS));
        assert!(slots.len() > usize::from(SLOTS) / 2);
        assert_ne!(
            key.account(environment, Uuid::from_u128(2)),
            key.account(Uuid::from_u128(2), Uuid::from_u128(2))
        );
    }
}
