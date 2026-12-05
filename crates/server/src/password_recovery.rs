//! Standalone local-password recovery foundations, independent of invitations
//! and signup. Budget admission is not proof or password-mutation authority.
pub mod budgets;
pub mod configuration;

#[cfg(test)]
mod tests;
