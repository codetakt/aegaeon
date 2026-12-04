use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

pub(super) fn generate(
    binding: &[u8; 32],
) -> Result<(Zeroizing<String>, [u8; 32]), RepositoryError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    aegaeon_crypto::rand::fill_random(secret.as_mut()).map_err(|_| RepositoryError::Unavailable)?;
    Ok((
        Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_ref())),
        hash(binding, &secret),
    ))
}

pub(super) fn matches(binding: &[u8; 32], expected: &[u8], presented: &str) -> bool {
    if presented.len() != 43 || expected.len() != 32 {
        return false;
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    if URL_SAFE_NO_PAD
        .decode_slice(presented, secret.as_mut())
        .ok()
        != Some(32)
        || Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_ref())).as_str() != presented
    {
        return false;
    }
    crate::util::constant_time_eq(&hash(binding, &secret), expected)
}

fn hash(binding: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let mut hash = aegaeon_crypto::hash::Sha256Hasher::new();
    hash.update(b"Aegaeon/contact-verification/v1\0");
    hash.update(binding);
    hash.update(secret);
    hash.finalize()
}
