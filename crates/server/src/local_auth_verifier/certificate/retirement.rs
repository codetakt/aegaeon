//! Inventory previously authenticated paths even after expiry. These
//! predicates are for removal only and must never authorize a ceremony.
use super::{
    alg, anchor_id, public_key, verify_crl_signature, AnchorId, CertificateDer, Duration,
    EndEntityCert, Fields, KeyUsage, ParsedCrl, UnixTime,
};
use der::Reader;

pub(in crate::local_auth_verifier) fn signer_reaches_anchor(
    chain: &[Vec<u8>],
    root: &[u8],
    staged: i64,
) -> Option<bool> {
    let (leaf, rest) = chain.split_first()?;
    let leaf = CertificateDer::from(leaf.as_slice());
    let signer = EndEntityCert::try_from(&leaf).ok()?;
    let root = CertificateDer::from(root);
    let anchor = webpki::anchor_from_trusted_cert(&root).ok()?;
    let cas: Vec<_> = rest
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // Reconstruct only the signer path at admission time. Current CRL
    // freshness of an unrelated issuer must not affect dependency detection.
    Some(
        signer
            .verify_for_usage(
                &[
                    alg::ECDSA_P256_SHA256,
                    alg::ECDSA_P384_SHA384,
                    alg::ED25519,
                    alg::RSA_PKCS1_2048_8192_SHA256,
                    alg::RSA_PKCS1_2048_8192_SHA384,
                    alg::RSA_PKCS1_2048_8192_SHA512,
                    alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                ],
                &[anchor],
                &cas,
                UnixTime::since_unix_epoch(Duration::from_secs(staged.try_into().ok()?)),
                KeyUsage::required_if_present(&[0x55, 0x1d, 0x25, 0]),
                None,
                None,
            )
            .is_ok(),
    )
}

fn parent_signed(child: &[u8], parent: &AnchorId) -> Option<()> {
    let mut cert = Fields::new(child)?.seq()?;
    let tbs = cert.0.tlv_bytes().ok()?;
    let algorithm = cert.pop(0x30)?;
    let signature = cert.pop(3)?.strip_prefix(&[0])?;
    let mut fields = Fields::new(tbs)?.seq()?;
    fields.pop(0xa0)?;
    fields.pop(2)?;
    fields.pop(0x30)?;
    if fields.pop(0x30)? != parent.0 {
        return None;
    }
    verify_crl_signature(
        public_key(Fields::new(&parent.1)?)?,
        algorithm,
        tbs,
        signature,
    )
}

pub(crate) fn crl_reaches_anchor(
    der: &[u8],
    issued: i64,
    chain: &[Vec<u8>],
    root: &[u8],
) -> Option<bool> {
    let list = ParsedCrl::parse(der, issued.try_into().ok()?)?;
    let root = anchor_id(root)?;
    let signed = |id: &AnchorId| {
        if id.0 != list.issuer {
            return None;
        }
        verify_crl_signature(
            public_key(Fields::new(&id.1)?)?,
            list.signature_algorithm,
            list.tbs,
            list.signature,
        )
    };
    if signed(&root).is_some() {
        return Some(true);
    }
    let Some((first, _)) = chain.split_first() else {
        return Some(false);
    };
    // A supplied chain must authenticate the list and each supplied hop.
    // A broken link is indeterminate, never proof that a CRL is orphaned.
    signed(&anchor_id(first)?)?;
    for (idx, child) in chain.iter().enumerate() {
        if anchor_id(child)? == root || parent_signed(child, &root).is_some() {
            return Some(true);
        }
        if let Some(parent) = chain.get(idx + 1) {
            parent_signed(child, &anchor_id(parent)?)?;
        }
    }
    Some(false)
}
