use super::keys::TotpKeys;
use crate::local_credentials::LocalCredentialAuthority;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub(super) const COOKIE: &str = "aegaeon_totp_pending";
pub(super) const CSRF: &str = "aegaeon_totp_csrf";
pub(super) const TTL: i64 = 300;
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Purpose {
    SignIn,
    Manage,
    Enroll,
    Rotate,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub purpose: Purpose,
    pub password: LocalCredentialAuthority,
    pub expires: i64,
    pub primary_time: u64,
    pub csrf: String,
    pub original_csrf: String,
    pub identifier: String,
    pub return_to: Option<String>,
    pub requested_acr: Option<String>,
    pub expected: Option<(Uuid, i64)>,
    pub seed: Vec<u8>,
    pub sha1: bool,
    pub device: String,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.csrf.zeroize();
        self.original_csrf.zeroize();
        self.identifier.zeroize();
    }
}
impl Pending {
    pub(super) fn seal(&self, keys: &TotpKeys, issuer: &str) -> Result<String, ()> {
        let key = keys.pending_key(keys.active_id(), issuer)?;
        let mut nonce = [0; 12];
        aegaeon_crypto::rand::fill_random(&mut nonce).map_err(|_| ())?;
        let plaintext = Zeroizing::new(serde_json::to_vec(self).map_err(|_| ())?);
        let ciphertext = aegaeon_crypto::jwe::encrypt_a256gcm(
            key.as_slice(),
            &nonce,
            &plaintext,
            issuer.as_bytes(),
        )
        .map_err(|_| ())?;
        let mut bytes = Vec::from(nonce);
        bytes.extend(ciphertext);
        let encoded = format!("{}.{}", keys.active_id(), URL_SAFE_NO_PAD.encode(bytes));
        (encoded.len() <= 3800).then_some(encoded).ok_or(())
    }
    pub(super) fn open(raw: &str, keys: &TotpKeys, issuer: &str, now: i64) -> Result<Self, ()> {
        if raw.len() > 3800 {
            return Err(());
        }
        let (id, bytes) = raw.split_once('.').ok_or(())?;
        let id = id.parse().map_err(|_| ())?;
        let mut key = keys.pending_key(id, issuer)?;
        let bytes = URL_SAFE_NO_PAD.decode(bytes).map_err(|_| ())?;
        if bytes.len() < 28 {
            return Err(());
        }
        let split = bytes.len() - 16;
        let plaintext = Zeroizing::new(
            aegaeon_crypto::jwe::decrypt_a256gcm(
                key.as_mut(),
                &bytes[..12],
                &bytes[12..split],
                &bytes[split..],
                issuer.as_bytes(),
            )
            .map_err(|_| ())?,
        );
        let value: Self = serde_json::from_slice(&plaintext).map_err(|_| ())?;
        if value.password.issuer() != issuer
            || now < 0
            || value.expires <= now
            || value.expires > now.saturating_add(TTL)
            || value.primary_time > u64::try_from(now).map_err(|_| ())?
            || value.csrf.len() != 43
            || value.device.len() != 43
        {
            return Err(());
        }
        Ok(value)
    }
}
/// RFC 4648 base32 without padding. The enrollment channel is deliberately
/// private; never include this value in telemetry, links or hidden inputs.
pub(super) fn seed_base32(bytes: &[u8]) -> Zeroizing<String> {
    const ABC: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::new());
    let mut acc = 0u16;
    let mut bits = 0u8;
    for &byte in bytes {
        acc = (acc << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ABC[usize::from((acc >> bits) & 31)]));
        }
    }
    if bits > 0 {
        out.push(char::from(ABC[usize::from((acc << (5 - bits)) & 31)]));
    }
    out
}
