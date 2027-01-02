//! Dedicated TOTP wrapping keys; never reuse signing-key handles as seed keys.
use crate::local_credentials::factors::{WrappingKey, WrappingKeys};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub struct TotpKeys(Vec<Key>);
struct Key {
    id: Uuid,
    bytes: Zeroizing<[u8; 32]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Uuid,
    key: String,
}
impl Drop for Input {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl TotpKeys {
    /// Load an ordered JSON keyring (active key first). Missing configuration
    /// disables TOTP ceremonies; malformed configuration fails startup.
    ///
    /// # Errors
    /// Returns an opaque configuration error without key material.
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        match std::env::var("AEGAEON_TOTP_WRAPPING_KEYS") {
            Ok(raw) => Self::parse(&Zeroizing::new(raw)).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err("invalid TOTP wrapping keyring"),
        }
    }
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let input: Vec<Input> =
            serde_json::from_str(raw).map_err(|_| "invalid TOTP wrapping keyring")?;
        if input.is_empty() || input.len() > 8 {
            return Err("invalid TOTP wrapping keyring");
        }
        let mut keys: Vec<Key> = Vec::new();
        for item in input {
            if item.id.is_nil() || keys.iter().any(|k| k.id == item.id) {
                return Err("invalid TOTP wrapping keyring");
            }
            let decoded = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(&item.key)
                    .map_err(|_| "invalid TOTP wrapping keyring")?,
            );
            let bytes: [u8; 32] = decoded
                .as_slice()
                .try_into()
                .map_err(|_| "invalid TOTP wrapping keyring")?;
            keys.push(Key {
                id: item.id,
                bytes: Zeroizing::new(bytes),
            });
        }
        Ok(Self(keys))
    }
    pub(super) fn wrapping(&self) -> (WrappingKey<'_>, Vec<WrappingKey<'_>>) {
        let key = &self.0[0];
        (
            WrappingKey {
                id: key.id,
                key: &key.bytes,
            },
            self.0[1..]
                .iter()
                .map(|k| WrappingKey {
                    id: k.id,
                    key: &k.bytes,
                })
                .collect(),
        )
    }
    pub(super) fn ring<'a>(
        active: WrappingKey<'a>,
        previous: &'a [WrappingKey<'a>],
    ) -> WrappingKeys<'a> {
        WrappingKeys { active, previous }
    }
    pub(super) fn active_id(&self) -> Uuid {
        self.0[0].id
    }
    pub(super) fn pending_key(&self, id: Uuid, issuer: &str) -> Result<Zeroizing<[u8; 32]>, ()> {
        let key = self.0.iter().find(|key| key.id == id).ok_or(())?;
        aegaeon_crypto::hkdf::derive_sha256_32(
            key.bytes.as_slice(),
            issuer.as_bytes(),
            b"aegaeon/browser-totp-pending/v1",
        )
        .map_err(|_| ())
    }
    #[cfg(test)]
    pub(in crate::web) fn fixture() -> Self {
        Self(vec![Key {
            id: Uuid::from_u128(576),
            bytes: Zeroizing::new([17; 32]),
        }])
    }
}
