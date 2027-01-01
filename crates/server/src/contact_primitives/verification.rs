//! Authenticated contact changes. Proof, contact, audit and encrypted messages
//! share PostgreSQL transactions; plaintext capabilities never leave the producer.
use crate::local_credentials::{FreshLocalAuthentication, LocalCredentialAuthority};
use crate::organizations::{
    lifecycle::Selection,
    notification_envelope::{MessageContext, PublicDeliveryKey, Revision, Scope},
    notification_outbox as outbox,
    repository::RepositoryError,
    AuthorityError,
};
use aegaeon_crypto::hash::sha256_digest;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

mod browser;
#[cfg(test)]
pub(crate) use browser::policy as browser_policy;
pub(crate) use browser::{session_policy as browser_session_policy, BrowserBinding};
mod completion;
mod context;
mod delivery;
mod messages;
mod proof;
mod requests;
mod withdrawal;
use context::Context;
pub(crate) use delivery::{admit_current, Authorized};
pub(crate) use withdrawal::release;

const PURPOSE: &str = "contact_verification";
const NOTICE: &str = "contact_changed";
const NOTICE_SECONDS: i64 = 86_400;

fn require(value: bool) -> Result<(), RepositoryError> {
    value
        .then_some(())
        .ok_or_else(|| AuthorityError::Forbidden.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Challenge {
    pub id: Uuid,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Completion {
    pub contact_id: Uuid,
    pub revision: i64,
}

/// Start or reconcile one exact authenticated request. The caller supplies a
/// stable operation ID and must inspect its result after response loss. A new ID
/// is an explicit reissue: it retires the previous pending proof, not a retry.
/// No password or plaintext proof is included in the returned receipt.
///
/// # Errors
/// Refuses stale authentication/configuration/generation, changed operation
/// inputs, exhausted finite budgets, unsafe delivery keys or storage failure.
pub async fn begin_change(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    address: &str,
    operation_id: Uuid,
) -> Result<Challenge, RepositoryError> {
    begin_change_bound(pool, fresh, None, address, operation_id).await
}

pub(crate) async fn begin_change_bound(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    browser: Option<&BrowserBinding>,
    address: &str,
    operation_id: Uuid,
) -> Result<Challenge, RepositoryError> {
    let address = super::delivery_address(address).map_err(|_| AuthorityError::Invalid)?;
    require(!operation_id.is_nil())?;
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let mut tx = connection.begin().await?;
        let context = Context::load(&mut tx, fresh).await?;
        browser::check(browser, &mut tx, &context, fresh.authority()).await?;
        let result =
            requests::begin(&mut tx, &context, fresh, browser, &address, operation_id).await?;
        require(fresh.current_on(&mut tx).await?)?;
        browser::check(browser, &mut tx, &context, fresh.authority()).await?;
        crate::organizations::request_work::async_store::admit_current_commit()?;
        tx.commit().await?;
        Ok(result)
    }
    .await;
    connection.release().await;
    result
}

/// Confirm an address with its exact live proof and a new current password
/// check. This changes contact authority only; it does not authenticate a new
/// browser session, reset a password or change membership/stronger factors.
///
/// # Errors
/// Refuses replay, changed bindings or unavailable storage. On an unknown commit
/// outcome, inspect this operation; never automatically create a replacement.
pub async fn complete_change(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    operation_id: Uuid,
    presented: &str,
) -> Result<Completion, RepositoryError> {
    complete_change_bound(pool, fresh, None, operation_id, presented).await
}

pub(crate) async fn complete_change_bound(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    browser: Option<&BrowserBinding>,
    operation_id: Uuid,
    presented: &str,
) -> Result<Completion, RepositoryError> {
    require(!operation_id.is_nil() && presented.len() == 43)?;
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let mut tx = connection.begin().await?;
        crate::organizations::operators::mutations::identity_policy::lock_environment(
            &mut tx,
            fresh.authority().environment_id(),
        )
        .await?;
        let context = Context::load(&mut tx, fresh).await?;
        browser::check(browser, &mut tx, &context, fresh.authority()).await?;
        let result =
            completion::complete(&mut tx, &context, fresh, browser, operation_id, presented)
                .await?;
        require(fresh.current_on(&mut tx).await?)?;
        browser::check(browser, &mut tx, &context, fresh.authority()).await?;
        crate::organizations::request_work::async_store::admit_current_commit()?;
        tx.commit().await?;
        Ok(result)
    }
    .await;
    connection.release().await;
    result
}

/// Read the committed result under fresh current authentication. This does not
/// reconsume a proof or revive a superseded contact. `None` is not permission to
/// retry a mutation with another operation ID.
///
/// # Errors
/// Refuses foreign owners/configuration and unavailable current authority.
pub async fn inspect_change(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    operation_id: Uuid,
) -> Result<Option<Completion>, RepositoryError> {
    inspect_change_bound(pool, fresh, None, operation_id).await
}

pub(crate) async fn inspect_change_bound(
    pool: &PgPool,
    fresh: &FreshLocalAuthentication,
    browser: Option<&BrowserBinding>,
    operation_id: Uuid,
) -> Result<Option<Completion>, RepositoryError> {
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let mut tx = connection.begin().await?;
        let context = Context::load(&mut tx, fresh).await?;
        browser::check(browser, &mut tx, &context, fresh.authority()).await?;
        let result = sqlx::query("SELECT result_contact_id,result_revision FROM aegaeon.contact_verifications WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND state='consumed'")
            .bind(context.environment).bind(fresh.authority().end_user_id()).bind(operation_id)
            .fetch_optional(&mut *tx).await?.map(|row| Ok::<_,sqlx::Error>(Completion {
                contact_id: row.try_get("result_contact_id")?, revision: row.try_get("result_revision")?,
            })).transpose()?;
        tx.rollback().await?;
        Ok(result)
    }.await;
    connection.release().await;
    result
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::{
    configure as configure_browser_test, open_claimed_proof as open_browser_test_proof,
    test_credential,
};
