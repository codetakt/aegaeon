use super::budgets::{BudgetKey, Stage};
use zeroize::Zeroizing;

mod postgres;

#[test]
fn budget_key_debug_does_not_expose_secret_and_pin_is_stable() {
    let key = BudgetKey::new(Zeroizing::new([7; 32]));
    assert_eq!(key.pin(), BudgetKey::new(Zeroizing::new([7; 32])).pin());
    assert_ne!(key.pin(), BudgetKey::new(Zeroizing::new([8; 32])).pin());
    assert_eq!(format!("{key:?}"), "BudgetKey { .. }");
    assert_ne!(Stage::Request, Stage::Delivery);
}
