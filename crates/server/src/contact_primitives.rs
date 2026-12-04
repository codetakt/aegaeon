//! Shared contact syntax and authority, independent of signup and recovery policy.
//!
//! A syntactically valid address is not a verified contact or evidence of subject
//! ownership. Verification must bind an exact address to the current identity.

mod storage;
pub(crate) use storage::available_to_owner;
pub use storage::{find_unique, for_subject, Purpose, VerifiedContact};

pub mod configuration;
pub mod verification;

/// The supported mailbox profile does not accept quoted or internationalized
/// local parts. Return the exact spelling to bind the verified destination.
///
/// # Errors
/// Rejects unsupported mailbox syntax, controls, whitespace and oversized input.
pub fn delivery_address(value: &str) -> Result<String, InvalidAddress> {
    mailbox_parts(value)?;
    Ok(value.to_owned())
}

pub(crate) fn mailbox_parts(value: &str) -> Result<(&str, &str), InvalidAddress> {
    require(value.is_ascii() && value.len() <= 254)?;
    let (local, domain) = value.split_once('@').ok_or(InvalidAddress)?;
    require(!local.is_empty() && local.len() <= 64 && !domain.is_empty() && domain.len() <= 253)?;
    require(local.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&c))
    }))?;
    require(domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }))?;
    Ok((local, domain))
}

/// The login comparison key folds ASCII case across the whole supported address.
/// Keep the verified delivery spelling for outgoing mail.
pub(crate) fn comparison_key(value: &str) -> Result<String, InvalidAddress> {
    let mut key = delivery_address(value.trim())?;
    key.make_ascii_lowercase();
    Ok(key)
}

/// Does not retain the submitted address in errors or diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unsupported contact address")]
pub struct InvalidAddress;

fn require(condition: bool) -> Result<(), InvalidAddress> {
    condition.then_some(()).ok_or(InvalidAddress)
}
