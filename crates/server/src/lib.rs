#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(deprecated))]
#![allow(clippy::multiple_crate_versions)]
// The server pulls multiple ecosystem stacks (Axum, sqlx, crypto, OpenTelemetry)
// that currently depend on divergent support-crate versions. We allow this
// narrowly at the crate boundary until the dependency graph converges.
pub mod application_authorization;
pub mod attribute_mapping;
pub(crate) mod audit_safety;
pub mod authcode;
pub mod bcp_policy;
pub mod client_registry;
pub mod config;
pub mod contact_primitives;
pub mod db;
pub mod dcr;
pub mod dcr_persistence;
pub mod device_authz;
pub mod end_user_profiles;
pub mod federation;
pub mod form_post;
pub mod hosted_brand_asset;
pub mod jwk_types;
pub mod management;
pub mod metadata;
pub mod middleware;
mod oauth_basic;
mod oauth_error;
pub mod oauth_profile;
pub(crate) mod oauth_scope;
mod offline_consent;
pub mod oidc;
#[cfg(feature = "openapi")]
pub mod openapi;
mod organization_schema;
pub mod organizations;
pub mod outbound_http;
pub mod par;
pub mod password_recovery;
pub(crate) mod redis_io;
pub mod remembered_consent;
pub mod request_object;
pub mod request_object_store;
pub mod resource_audience;
pub mod runtime_authority;
pub(crate) mod runtime_authority_queries;
pub mod runtime_clients;
pub mod runtime_configuration;
pub mod runtime_fatal;
pub mod runtime_keys;
pub mod runtime_restart;
mod runtime_security_cleanup;
// Kani selects pure decision harnesses and its explicit OIDC session model.
// Native startup must not substitute that model for PostgreSQL construction.
#[cfg(not(kani))]
pub mod server_runtime;
pub mod stepup;
pub mod subject_ownership;
pub mod upstream;
pub mod util;
pub mod web;

pub mod key_encryption;
#[cfg(test)]
pub mod key_rotation;
pub mod kms;
pub(crate) mod local_auth_ceremonies;
pub(crate) mod local_auth_role_assurance;
pub mod local_auth_verifier;
pub mod local_credentials;
pub mod lti;
pub mod metrics_integration;
pub mod metrics_support;
pub mod policy;
pub mod ssrf;
#[cfg(test)]
mod test_utils;

#[cfg(kani)]
mod kani_test;

#[cfg(test)]
mod rfc_tests;

/// Install the process-wide rustls crypto provider used by TLS clients.
pub fn install_rustls_crypto_provider() {
    aegaeon_crypto::tls::install_rustls_crypto_provider();
}

pub(crate) mod resource_authentication;
