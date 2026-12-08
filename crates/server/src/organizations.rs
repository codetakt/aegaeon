//! Native organization authority. This module does not infer authority from
//! editable profile claims, external organization names or operator sessions.
//!
//! The protocol integration must authenticate its caller and bind the original
//! authorization before using these values. A deserialized snapshot is not a
//! credential. See docs/design/organizations for activation dependencies.

mod access;
pub(crate) mod audit;
pub(crate) mod authentication;
pub mod commands;
pub(crate) mod consent;
pub mod delegation;
pub(crate) mod discovery;
pub(crate) mod environment_delivery;
pub mod http_input;
pub(crate) mod identity;
pub mod invitation_capabilities;
pub mod invitations;
pub mod lifecycle;
mod model;
pub mod notification_envelope;
pub mod notification_outbox;
pub mod notification_retry;
pub mod notification_worker;
pub mod operators;
pub mod repository;
pub mod request_work;
pub(crate) mod selected;
pub(crate) mod selection;
pub mod snapshot;
pub mod store_observation;
pub(crate) mod support;
pub mod witness;

pub use access::{
    AccessAuthority, AccessDecision, AccessInput, AccessRequest, AuthorizationCeiling, Binding,
    MembershipCeiling,
};
pub(crate) use model::{valid_key, MAX_PRIVILEGES};
pub use model::{
    AuthorityError, Membership, MembershipState, Organization, OrganizationState, RoleDefinition,
    Scope, MAX_ROLES, ORGANIZATION_ACCESS_TYPE,
};

#[cfg(test)]
pub(crate) mod repository_tests;
#[cfg(test)]
mod tests;
