use super::{invalid, unavailable, Browser};
use crate::web::AppState;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const OVERHEAD: usize = 1 + 12 + 16;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    pub(super) client_id: String,
    id: Uuid,
}

/// The signed hint is checked at entry. Only its verification result and time
/// survive the request. The browser supplies the secret needed to use a record.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Continuation {
    pub(super) registration: Option<Registration>,
    pub(super) post_logout_redirect_uri: Option<String>,
    pub(super) state: Option<String>,
    pub(super) ui_locales: Option<String>,
    pub(super) hint_verified: bool,
    pub(super) verified_at: i64,
    pub(super) entry_session: Option<String>,
}

impl Continuation {
    pub(super) fn check_browser(&self, browser: &Browser) -> Result<(), Response> {
        if self.entry_session.is_some() && self.entry_session != browser.subject_reference() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn client_id(&self) -> Option<&str> {
        self.registration.as_ref().map(|r| r.client_id.as_str())
    }

    pub(super) async fn check_registration(
        &self,
        state: &AppState,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), Response> {
        if let Some(expected) = &self.registration {
            let found = registration(
                state,
                tx,
                &expected.client_id,
                self.post_logout_redirect_uri.as_deref(),
            )
            .await?;
            if found.id != expected.id {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

pub(super) async fn registration(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    client_id: &str,
    redirect: Option<&str>,
) -> Result<Registration, Response> {
    // Management, DCR and configuration activation lock the Environment
    // before changing a registration. Retain this lock through the decision.
    sqlx::query("SELECT id FROM aegaeon.environments WHERE id=$1 FOR SHARE")
        .bind(state.environment_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| unavailable("registration_lock"))?
        .ok_or_else(invalid)?;
    let host = crate::web::issuer_host_from_url(&state.issuer).ok_or_else(invalid)?;
    let current = crate::runtime_clients::load_authorization_client_in_tx(tx, &host, client_id)
        .await
        .map_err(|_| unavailable("registration_lookup"))?
        .ok_or_else(invalid)?;
    if current.environment_id != state.environment_id
        || redirect.is_some_and(|uri| {
            !current
                .client
                .post_logout_redirect_uris
                .iter()
                .any(|allowed| allowed == uri)
        })
    {
        return Err(invalid());
    }
    Ok(Registration {
        client_id: client_id.to_owned(),
        id: current.registration_id,
    })
}

fn context(state: &AppState, id: Uuid) -> Vec<u8> {
    let mut aad = b"aegaeon/logout-confirmation/v1".to_vec();
    aad.extend_from_slice(state.environment_id.as_bytes());
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(state.issuer.as_bytes());
    aad
}

pub(super) fn seal(
    state: &AppState,
    id: Uuid,
    secret: &str,
    value: &Continuation,
) -> Result<Vec<u8>, Response> {
    let aad = context(state, id);
    let key = aegaeon_crypto::hkdf::derive_sha256_32(secret.as_bytes(), id.as_bytes(), &aad)
        .map_err(|_| unavailable("continuation_key"))?;
    let mut nonce = [0; 12];
    aegaeon_crypto::rand::fill_random(&mut nonce).map_err(|_| unavailable("entropy"))?;
    let plain =
        Zeroizing::new(serde_json::to_vec(value).map_err(|_| unavailable("continuation_encode"))?);
    if plain.len() > crate::web::authorization_transactions::MAX_SNAPSHOT_BYTES {
        return Err(invalid());
    }
    let cipher = aegaeon_crypto::jwe::encrypt_a256gcm(key.as_ref(), &nonce, &plain, &aad)
        .map_err(|_| unavailable("continuation_seal"))?;
    let mut envelope = Vec::with_capacity(1 + nonce.len() + cipher.len());
    envelope.push(VERSION);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&cipher);
    Ok(envelope)
}

pub(super) fn open(
    state: &AppState,
    id: Uuid,
    secret: &str,
    envelope: &[u8],
) -> Result<Continuation, Response> {
    if envelope.len() <= OVERHEAD
        || envelope.len() > OVERHEAD + crate::web::authorization_transactions::MAX_SNAPSHOT_BYTES
        || envelope[0] != VERSION
    {
        return Err(invalid());
    }
    let aad = context(state, id);
    let mut key = aegaeon_crypto::hkdf::derive_sha256_32(secret.as_bytes(), id.as_bytes(), &aad)
        .map_err(|_| unavailable("continuation_key"))?;
    let (cipher, tag) = envelope[13..].split_at(envelope.len() - OVERHEAD);
    let plain = Zeroizing::new(
        aegaeon_crypto::jwe::decrypt_a256gcm(key.as_mut(), &envelope[1..13], cipher, tag, &aad)
            .map_err(|_| invalid())?,
    );
    serde_json::from_slice(&plain).map_err(|_| invalid())
}
