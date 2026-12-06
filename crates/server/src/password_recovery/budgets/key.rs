use super::SLOTS;
use aegaeon_crypto::{hash::sha256_digest, mac::HmacSha256Key};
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

    fn tag(&self, environment: Uuid, purpose: &[u8], value: &[u8]) -> Vec<u8> {
        let message = Zeroizing::new(
            [
                b"aegaeon-password-recovery-budget-v1\0".as_slice(),
                environment.as_bytes(),
                purpose,
                b"\0",
                value,
            ]
            .concat(),
        );
        HmacSha256Key::new(self.0.as_ref()).sign(&message)
    }

    pub(super) fn slot(&self, environment: Uuid, purpose: &[u8], value: &[u8]) -> [u8; 32] {
        let tag = self.tag(environment, purpose, value);
        let slot = u16::from_be_bytes([tag[0], tag[1]]) % SLOTS;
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
    fn recovery_budget_tag_preserves_the_persisted_v1_encoding() {
        let key = BudgetKey::new(Zeroizing::new([9; 32]));
        let expected = [
            114, 232, 69, 161, 230, 177, 226, 112, 74, 204, 71, 211, 63, 113, 189, 84, 242, 233,
            63, 135, 186, 242, 68, 167, 69, 233, 244, 218, 89, 98, 31, 147,
        ];
        assert_eq!(
            key.tag(Uuid::from_u128(1), b"address", b"address@example.test"),
            expected
        );
    }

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
