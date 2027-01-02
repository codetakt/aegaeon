//! Offline path construction and profile checks. webpki authenticates the
//! path and CRLs. The DER reader enforces additional constraints on the
//! exact certificates in that path, including non-TLS key usage.
use aegaeon_pure::local_auth::{
    attestation::{MAX_CERTS, MAX_CERT_BYTES},
    cose::Algorithm,
    mds::Aaguid,
};
use der::{
    asn1::{AnyRef, BitStringRef, GeneralizedTime, PrintableStringRef, UtcTime},
    Decode, Reader, SliceReader,
};
use rustls_pki_types::{CertificateDer, UnixTime};
use std::{collections::BTreeSet, time::Duration};
use webpki::{
    aws_lc_rs as alg, BorrowedCertRevocationList, CertRevocationList, EndEntityCert,
    ExpirationPolicy, KeyUsage, RevocationOptionsBuilder,
};
mod crl;
mod retirement;
pub(crate) use retirement::crl_reaches_anchor;
pub(super) use retirement::signer_reaches_anchor;
#[cfg(test)]
mod tests;
use crl::ParsedCrl;

#[derive(Clone, Copy)]
pub(super) enum PublicKey<'a> {
    Web(Algorithm, &'a [u8]),
    Rsa(&'a [u8]),
}

struct Fields<'a>(SliceReader<'a>);

impl<'a> Fields<'a> {
    fn new(raw: &'a [u8]) -> Option<Self> {
        Some(Self(SliceReader::new(raw).ok()?))
    }
    fn done(&self) -> bool {
        self.0.is_finished()
    }
    fn pop(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.0.peek_byte()? != tag {
            return None;
        }
        Some(self.0.decode::<AnyRef<'a>>().ok()?.value())
    }
    fn seq(&mut self) -> Option<Self> {
        Self::new(self.pop(0x30)?)
    }
    fn directory_string(&mut self) -> Option<&'a [u8]> {
        match self.0.peek_byte()? {
            0x0c => self.pop(0x0c),
            0x13 => {
                let value = self.pop(0x13)?;
                PrintableStringRef::new(value).ok()?;
                Some(value)
            }
            _ => None,
        }
    }
    fn time(&mut self) -> Option<u64> {
        let time = match self.0.peek_byte()? {
            0x17 => self.0.decode::<UtcTime>().ok()?.to_unix_duration(),
            0x18 => self.0.decode::<GeneralizedTime>().ok()?.to_unix_duration(),
            _ => return None,
        };
        Some(time.as_secs())
    }
    fn tbs(raw: &'a [u8]) -> Option<Self> {
        let mut outer = Self::new(raw)?;
        let mut signed = outer.seq()?;
        if !outer.done() {
            return None;
        }
        signed.seq()
    }
}

fn public_key(mut spki: Fields<'_>) -> Option<PublicKey<'_>> {
    let algorithm = spki.pop(0x30)?;
    let bits = spki.0.decode::<BitStringRef<'_>>().ok()?.as_bytes()?;
    if !spki.done() {
        return None;
    }
    match algorithm {
        b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
            if bits.len() == 65 && bits[0] == 4 =>
        {
            Some(PublicKey::Web(Algorithm::Es256, bits))
        }
        b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22"
            if bits.len() == 97 && bits[0] == 4 =>
        {
            Some(PublicKey::Web(Algorithm::Es384, bits))
        }
        b"\x06\x03\x2b\x65\x70" if bits.len() == 32 => {
            Some(PublicKey::Web(Algorithm::Ed25519, bits))
        }
        b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00" => Some(PublicKey::Rsa(bits)),
        _ => None,
    }
}

fn subject_name(mut subject: Fields<'_>) -> Option<()> {
    let mut found = BTreeSet::new();
    while !subject.done() {
        let mut set = Fields::new(subject.pop(0x31)?)?;
        // A relative distinguished name is a nonempty SET OF attributes.
        // DER sorts them by their complete encodings, including the length.
        let mut previous = None;
        if set.done() {
            return None;
        }
        while !set.done() {
            let encoded = set.0.tlv_bytes().ok()?;
            if previous.is_some_and(|prev| prev > encoded) {
                return None;
            }
            previous = Some(encoded);
            let mut attr = Fields::new(encoded)?.seq()?;
            let oid = attr.pop(6)?;
            let value = match oid {
                [0x55, 4, 6] => {
                    let country = attr.pop(0x13)?;
                    if country.len() != 2 || !country.iter().all(u8::is_ascii_uppercase) {
                        return None;
                    }
                    country
                }
                [0x55, 4, 11] => {
                    let ou = attr.directory_string()?;
                    if ou != b"Authenticator Attestation" {
                        return None;
                    }
                    ou
                }
                [0x55, 4, 3 | 10] => attr.directory_string()?,
                _ => {
                    attr.0.decode::<AnyRef<'_>>().ok()?;
                    if !attr.done() {
                        return None;
                    }
                    continue;
                }
            };
            let text = std::str::from_utf8(value).ok()?;
            if text.trim().is_empty()
                || text.chars().any(char::is_control)
                || !attr.done()
                || !found.insert(oid)
            {
                return None;
            }
        }
    }
    (found.len() == 4).then_some(())
}

#[derive(Clone, Copy)]
pub(super) struct Packed<'a> {
    pub id: &'a Aaguid,
    pub registered_at: i64,
}

#[derive(Clone, Copy)]
pub(super) enum Usage<'a> {
    Metadata,
    Ordinary(Packed<'a>),
    Hardware(Packed<'a>, &'a super::Snapshot<'a>),
}

/// Subject and SPKI each use a DER sequence. Comparing their contents
/// separately preserves the boundary and ignores serial/validity changes.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct AnchorId(Vec<u8>, Vec<u8>);

pub(super) fn anchor_id(der: &[u8]) -> Option<AnchorId> {
    let mut tbs = Fields::tbs(der)?;
    if tbs.0.peek_byte() == Some(0xa0) {
        tbs.pop(0xa0)?;
    }
    tbs.pop(2)?; // serial
    tbs.pop(0x30)?; // signature
    tbs.pop(0x30)?; // issuer
    tbs.pop(0x30)?; // validity
    Some(AnchorId(tbs.pop(0x30)?.to_vec(), tbs.pop(0x30)?.to_vec()))
}

pub(super) struct Verified<'a> {
    pub key: PublicKey<'a>,
    pub anchor: AnchorId,
    pub has_aaguid: bool,
}

#[derive(Clone, Copy)]
enum Role<'a> {
    Packed(&'a Aaguid),
    Metadata,
    Authority(usize),
}

fn constraints(bytes: &[u8], role: Role<'_>) -> Option<()> {
    if let Role::Authority(below) = role {
        let mut outer = Fields::new(bytes)?;
        let mut seq = outer.seq()?;
        if !outer.done() || !seq.0.decode::<bool>().ok()? {
            return None;
        }
        if !seq.done() && below > usize::from(seq.0.decode::<u16>().ok()?) {
            return None;
        }
        return seq.done().then_some(());
    }
    // cA is DEFAULT FALSE in DER. No pathLenConstraint on a leaf.
    (bytes == [0x30, 0]).then_some(())
}

fn extensions(bytes: &[u8], role: Role<'_>) -> Option<bool> {
    let mut outer = Fields::new(bytes)?;
    const AAGUID_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0xe5, 0x1c, 1, 1, 4];
    let mut extensions = outer.seq()?;
    if !outer.done() {
        return None;
    }
    let mut seen = BTreeSet::new();
    while !extensions.done() {
        let mut extension = extensions.seq()?;
        let oid = extension.pop(6)?;
        if !seen.insert(oid) {
            return None;
        }
        let critical = extension.0.peek_byte() == Some(1);
        if critical && !extension.0.decode::<bool>().ok()? {
            return None;
        }
        let value = extension.pop(4)?;
        if !extension.done() {
            return None;
        }
        match oid {
            [0x55, 0x1d, 0x13] => constraints(value, role)?,
            [0x55, 0x1d, 0x0f] => {
                let usage = BitStringRef::from_der(value).ok()?;
                let flags = *usage.raw_bytes().first()?;
                let valid = match role {
                    Role::Authority(_) => flags & 0x06 == 0x06,
                    _ => flags & 0x84 == 0x80,
                };
                if !valid {
                    return None;
                }
            }
            AAGUID_OID => {
                let Role::Packed(id) = role else {
                    return None;
                };
                if critical || value.strip_prefix(&[4, 16])? != id {
                    return None;
                }
            }
            // EKU is a restriction, even for these non-TLS verification
            // purposes. Only anyExtendedKeyUsage admits this purpose.
            [0x55, 0x1d, 0x25] => {
                let mut outer = Fields::new(value)?;
                let mut purposes = outer.seq()?;
                let mut any = false;
                while !purposes.done() {
                    any |= purposes.pop(6)? == [0x55, 0x1d, 0x25, 0];
                }
                if !outer.done() || !any {
                    return None;
                }
            }
            _ if critical => return None,
            _ => (),
        }
    }
    if matches!(role, Role::Authority(_)) && !seen.contains(&[0x55u8, 0x1d, 0x0f][..]) {
        return None;
    }
    (matches!(role, Role::Metadata) || seen.contains(&[0x55u8, 0x1d, 0x13][..]))
        .then(|| seen.contains(AAGUID_OID))
}

fn profile<'a>(der: &'a [u8], role: Role<'_>, now: u64) -> Option<(Fields<'a>, bool)> {
    let mut tbs = Fields::tbs(der)?;
    if tbs.pop(0xa0)? != [2, 1, 2] {
        return None;
    }
    tbs.pop(2)?;
    tbs.pop(0x30)?;
    tbs.pop(0x30)?;
    let mut validity = tbs.seq()?;
    if now < validity.time()? || now > validity.time()? || !validity.done() {
        return None;
    }
    let subject = tbs.seq()?;
    if matches!(role, Role::Packed(_)) {
        subject_name(subject)?;
    }
    let spki = tbs.seq()?;
    let has_aaguid = if tbs.done() && matches!(role, Role::Metadata) {
        false
    } else {
        extensions(tbs.pop(0xa3)?, role)?
    };
    tbs.done().then_some((spki, has_aaguid))
}

// A currently supplied anchor may be a later certificate for the same
// subject and key. Retain historical leaf/intermediate validity, while
// requiring a later-issued anchor to be valid at the current time.
fn anchor_path_time(der: &[u8], registered_at: u64, now: u64) -> Option<u64> {
    let mut tbs = Fields::tbs(der)?;
    tbs.pop(0xa0)?;
    tbs.pop(2)?;
    tbs.pop(0x30)?;
    tbs.pop(0x30)?;
    let mut validity = tbs.seq()?;
    let not_before = validity.time()?;
    if not_before <= registered_at {
        Some(registered_at)
    } else {
        (not_before <= now).then_some(now)
    }
}

fn offline_crls<'a>(input: &[&'a [u8]], now: u64) -> Option<Vec<CertRevocationList<'a>>> {
    let mut issuers = BTreeSet::new();
    let mut lists = Vec::new();
    for &der in input {
        // One current, complete CRL per issuer. Never let an earlier list
        // mask a later revocation. Reject future thisUpdate as well.
        let parsed = ParsedCrl::parse(der, now)?;
        if !issuers.insert(parsed.issuer) {
            return None;
        }
        let list = CertRevocationList::Borrowed(BorrowedCertRevocationList::from_der(der).ok()?);
        if list.issuing_distribution_point().is_some() {
            return None;
        }
        lists.push(list);
    }
    Some(lists)
}

pub(super) fn verify<'a>(
    chain: &[&'a [u8]],
    roots: &[&[u8]],
    crls: &[&[u8]],
    now: i64,
    usage: Usage<'_>,
) -> Option<Verified<'a>> {
    if chain.len() > MAX_CERTS || chain.iter().any(|c| c.len() > MAX_CERT_BYTES) {
        return None;
    }
    let (leaf, supplied) = chain.split_first()?;
    // Reconstruct a packed path at registration, even after the batch
    // certificate expires. Always check CRL windows at the current time.
    let (registered_at, role) = match usage {
        Usage::Metadata => (now, Role::Metadata),
        Usage::Ordinary(p) | Usage::Hardware(p, _) => (p.registered_at, Role::Packed(p.id)),
    };
    if registered_at > now {
        return None;
    }
    let path_time = u64::try_from(registered_at).ok()?;
    let now = u64::try_from(now).ok()?;
    let leaf_der = CertificateDer::from(*leaf);
    let end = EndEntityCert::try_from(&leaf_der).ok()?;
    let (spki, has_aaguid) = profile(leaf, role, path_time)?;
    let key = public_key(spki)?;
    let supplied_ids: Vec<_> = supplied.iter().map(|cert| anchor_id(cert)).collect();
    let lists = offline_crls(crls, now)?;
    let refs: Vec<_> = lists.iter().collect();
    let revocation = RevocationOptionsBuilder::new(&refs)
        .ok()?
        .with_depth(webpki::RevocationCheckDepth::Chain)
        .with_status_policy(webpki::UnknownStatusPolicy::Deny)
        .with_expiration_policy(ExpirationPolicy::Enforce)
        .build();
    for &root in roots {
        let Some(id) = anchor_id(root) else {
            continue;
        };
        // Without a matching leaf extension, hardware policy needs an
        // exclusive anchor. A shared root must not hide a later eligible CA.
        if matches!(
            usage,
            Usage::Hardware(packed, snapshot)
                if !has_aaguid && !snapshot.exclusive(&id, packed.id)
        ) {
            continue;
        }
        // x5c may continue above a trusted intermediate. Only its prefix
        // below this particular anchor participates in this path. Always
        // take the anchor and its constraints from the trusted inventory.
        let count = supplied_ids
            .iter()
            .position(|candidate| candidate.as_ref() == Some(&id))
            .unwrap_or(supplied.len());
        let intermediates = &supplied[..count];
        let Some(root_time) = anchor_path_time(root, path_time, now) else {
            continue;
        };
        if profile(root, Role::Authority(count), root_time).is_none()
            || intermediates
                .iter()
                .enumerate()
                .any(|(index, cert)| profile(cert, Role::Authority(index), path_time).is_none())
        {
            continue;
        }
        let cas: Vec<_> = intermediates
            .iter()
            .map(|&der| CertificateDer::from(der))
            .collect();
        let root_der = CertificateDer::from(root);
        let Ok(anchor) = webpki::anchor_from_trusted_cert(&root_der) else {
            continue;
        };
        let anchors = [anchor];
        let Ok(path) = end.verify_for_usage(
            &[
                alg::ECDSA_P256_SHA256,
                alg::ECDSA_P384_SHA384,
                alg::ED25519,
                alg::RSA_PKCS1_2048_8192_SHA256,
                alg::RSA_PKCS1_2048_8192_SHA384,
                alg::RSA_PKCS1_2048_8192_SHA512,
                alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            ],
            &anchors,
            &cas,
            UnixTime::since_unix_epoch(Duration::from_secs(path_time)),
            // No TLS purpose. An EKU restriction must permit anyExtendedKeyUsage.
            KeyUsage::required_if_present(&[0x55, 0x1d, 0x25, 0]),
            Some(revocation),
            None,
        ) else {
            continue;
        };
        if path
            .intermediate_certificates()
            .map(|c| c.der())
            .eq(cas.iter().cloned())
        {
            return Some(Verified {
                key,
                anchor: id,
                has_aaguid,
            });
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTrustAnchorInfo {
    pub subject_der_sha256: [u8; 32],
    pub spki_der_sha256: [u8; 32],
    pub not_before_epoch_secs: i64,
    pub not_after_epoch_secs: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCrlInfo {
    pub issuer_der_sha256: [u8; 32],
    pub issuer_display: String,
    pub this_update_epoch_secs: i64,
    pub next_update_epoch_secs: i64,
    /// Canonical unsigned big-endian value, zero-padded to 20 octets.
    pub crl_number: [u8; 20],
    /// Digest of the exact DER object whose fields were inspected.
    pub der_sha256: [u8; 32],
}

pub fn inspect_trust_anchor_der(der: &[u8], now: i64) -> Option<VerifiedTrustAnchorInfo> {
    if der.is_empty() || der.len() > MAX_CERT_BYTES {
        return None;
    }
    let now_u64 = u64::try_from(now).ok()?;
    let (spki, _) = profile(der, Role::Authority(0), now_u64)?;
    let _ = public_key(spki)?;
    let cert_der = CertificateDer::from(der);
    webpki::anchor_from_trusted_cert(&cert_der).ok()?;

    let mut tbs = Fields::tbs(der)?;
    let _ = tbs.pop(0xa0)?;
    let _ = tbs.pop(2)?;
    let _ = tbs.pop(0x30)?;
    let _ = tbs.pop(0x30)?;
    let mut validity = tbs.seq()?;
    let not_before = i64::try_from(validity.time()?).ok()?;
    let not_after = i64::try_from(validity.time()?).ok()?;
    if !validity.done() || not_after <= not_before {
        return None;
    }
    let AnchorId(subject_der, spki_der) = anchor_id(der)?;
    Some(VerifiedTrustAnchorInfo {
        subject_der_sha256: aegaeon_crypto::hash::sha256_digest(&subject_der),
        spki_der_sha256: aegaeon_crypto::hash::sha256_digest(&spki_der),
        not_before_epoch_secs: not_before,
        not_after_epoch_secs: not_after,
    })
}

fn encode_digest_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_issuer_summary(issuer_content: &[u8], issuer_hash: &[u8; 32]) -> String {
    let Some(mut subject) = Fields::new(issuer_content) else {
        return format!("sha256:{}", encode_digest_hex(issuer_hash));
    };
    let mut parts = Vec::new();
    while !subject.done() {
        let Some(mut set) = subject.pop(0x31).and_then(Fields::new) else {
            break;
        };
        while !set.done() {
            let Ok(encoded) = set.0.tlv_bytes() else {
                break;
            };
            let Some(mut attr) = Fields::new(encoded).and_then(|mut f| f.seq()) else {
                break;
            };
            let Some(oid) = attr.pop(6) else {
                continue;
            };
            let label = match oid {
                [0x55, 4, 3] => "CN",
                [0x55, 4, 10] => "O",
                [0x55, 4, 11] => "OU",
                [0x55, 4, 6] => "C",
                _ => continue,
            };
            if let Some(bytes) = attr.directory_string() {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
                        parts.push(format!("{label}={trimmed}"));
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        format!("sha256:{}", encode_digest_hex(issuer_hash))
    } else {
        let joined = parts.join(", ");
        if joined.len() > 512 {
            format!("sha256:{}", encode_digest_hex(issuer_hash))
        } else {
            joined
        }
    }
}

fn verify_crl_signature(
    key: PublicKey<'_>,
    alg_content: &[u8],
    tbs_tlv: &[u8],
    sig_bits: &[u8],
) -> Option<()> {
    match (key, alg_content) {
        (PublicKey::Web(Algorithm::Es256, k), b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02") => {
            aegaeon_crypto::signature::verify_ecdsa_p256_asn1(k, tbs_tlv, sig_bits).ok()
        }
        (PublicKey::Web(Algorithm::Es384, k), b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03") => {
            aegaeon_crypto::signature::verify_ecdsa_p384_asn1(k, tbs_tlv, sig_bits).ok()
        }
        (PublicKey::Web(Algorithm::Ed25519, k), b"\x06\x03\x2b\x65\x70") => {
            ffi::verify_ed25519(ffi::JwsAlg::EdDSA, k, tbs_tlv, sig_bits).then_some(())
        }
        (
            PublicKey::Rsa(k),
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
            | b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b",
        ) => aegaeon_crypto::signature::verify_rsa_pkcs1_sha256(k, tbs_tlv, sig_bits).ok(),
        (
            PublicKey::Rsa(k),
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c\x05\x00"
            | b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c",
        ) => alg::RSA_PKCS1_2048_8192_SHA384
            .verify_signature(k, tbs_tlv, sig_bits)
            .ok(),
        (
            PublicKey::Rsa(k),
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d\x05\x00"
            | b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d",
        ) => alg::RSA_PKCS1_2048_8192_SHA512
            .verify_signature(k, tbs_tlv, sig_bits)
            .ok(),
        _ => None,
    }
}

// Every non-anchor certificate needs a current, complete CRL authenticated
// by its exact parent key. Absence, bad signature or unknown coverage rejects.
fn child_not_revoked(
    active_crls_der: &[&[u8]],
    parent_subject: &[u8],
    parent_key: PublicKey<'_>,
    serial_bytes: &[u8],
    now: u64,
) -> Option<()> {
    let mut matching = Vec::new();
    for &der in active_crls_der {
        if ParsedCrl::issuer(der)? == parent_subject {
            matching.push(der);
        }
    }
    offline_crls(&matching, now)?;
    let der = matching.first()?;
    let list = ParsedCrl::parse(der, now)?;
    verify_crl_signature(
        parent_key,
        list.signature_algorithm,
        list.tbs,
        list.signature,
    )?;
    (!list.revoked.contains(serial_bytes)).then_some(())
}

fn verify_x509_child_signed_by_parent(
    child_der: &[u8],
    parent_subject: &[u8],
    parent_spki: Fields<'_>,
    active_crls_der: &[&[u8]],
    now: u64,
) -> Option<()> {
    let mut outer = Fields::new(child_der)?;
    let mut signed = outer.seq()?;
    if !outer.done() {
        return None;
    }
    let tbs_tlv = signed.0.tlv_bytes().ok()?;
    let sig_alg = signed.pop(0x30)?;
    let sig_bits = signed.0.decode::<BitStringRef<'_>>().ok()?.as_bytes()?;
    if !signed.done() {
        return None;
    }
    let mut tbs = Fields::new(tbs_tlv)?.seq()?;
    if tbs.pop(0xa0)? != [2, 1, 2] {
        return None;
    }
    let serial_bytes = tbs.pop(2)?;
    if tbs.pop(0x30)? != sig_alg || tbs.pop(0x30)? != parent_subject {
        return None;
    }
    let parent_key = public_key(parent_spki)?;
    child_not_revoked(
        active_crls_der,
        parent_subject,
        parent_key,
        serial_bytes,
        now,
    )?;
    verify_crl_signature(parent_key, sig_alg, tbs_tlv, sig_bits)
}

fn verify_crl_issuer_chain_to_trusted_anchor(
    supplied: &[&[u8]],
    trusted_anchors_der: &[&[u8]],
    active_crls_der: &[&[u8]],
    now_u64: u64,
) -> bool {
    if supplied.is_empty()
        || supplied.len() > 8
        || supplied
            .iter()
            .any(|c| c.is_empty() || c.len() > MAX_CERT_BYTES)
    {
        return false;
    }
    let supplied_ids: Vec<_> = supplied.iter().map(|cert| anchor_id(cert)).collect();
    for &root in trusted_anchors_der {
        let Some(root_id) = anchor_id(root) else {
            continue;
        };
        let count = supplied_ids
            .iter()
            .position(|candidate| candidate.as_ref() == Some(&root_id))
            .unwrap_or(supplied.len());
        let chain = &supplied[..count];
        let Some(root_time) = anchor_path_time(root, now_u64, now_u64) else {
            continue;
        };
        if profile(root, Role::Authority(count), root_time).is_none() {
            continue;
        }
        if webpki::anchor_from_trusted_cert(&CertificateDer::from(root)).is_err() {
            continue;
        }
        if count == 0 {
            // The pinned certificate, including its current profile/validity,
            // is authoritative even when supplied Subject/SPKI matches it.
            return true;
        }
        if chain
            .iter()
            .enumerate()
            .any(|(idx, cert)| profile(cert, Role::Authority(idx), now_u64).is_none())
        {
            continue;
        }
        let mut hop_ok = true;
        for idx in 0..count {
            let child = chain[idx];
            if idx + 1 < count {
                let parent = chain[idx + 1];
                let Some(AnchorId(parent_subject, _)) = anchor_id(parent) else {
                    hop_ok = false;
                    break;
                };
                let Some((parent_spki, _)) = profile(parent, Role::Authority(idx + 1), now_u64)
                else {
                    hop_ok = false;
                    break;
                };
                if verify_x509_child_signed_by_parent(
                    child,
                    &parent_subject,
                    parent_spki,
                    active_crls_der,
                    now_u64,
                )
                .is_none()
                {
                    hop_ok = false;
                    break;
                }
            } else {
                let Some((fresh_root_spki, _)) = profile(root, Role::Authority(count), root_time)
                else {
                    hop_ok = false;
                    break;
                };
                if verify_x509_child_signed_by_parent(
                    child,
                    &root_id.0,
                    fresh_root_spki,
                    active_crls_der,
                    now_u64,
                )
                .is_none()
                {
                    hop_ok = false;
                    break;
                }
            }
        }
        if hop_ok {
            return true;
        }
    }
    false
}

pub fn inspect_and_authenticate_crl_der(
    crl_der: &[u8],
    trusted_anchors_der: &[&[u8]],
    untrusted_issuer_chain_der: &[&[u8]],
    active_crls_der: &[&[u8]],
    now: i64,
) -> Option<VerifiedCrlInfo> {
    let now_u64 = u64::try_from(now).ok()?;
    let list = ParsedCrl::parse(crl_der, now_u64)?;
    offline_crls(&[crl_der], now_u64)?;
    let verifies = |cert_der: &[u8]| {
        let AnchorId(subject, _) = anchor_id(cert_der)?;
        if subject.as_slice() != list.issuer {
            return None;
        }
        let (spki, _) = profile(cert_der, Role::Authority(0), now_u64)?;
        verify_crl_signature(
            public_key(spki)?,
            list.signature_algorithm,
            list.tbs,
            list.signature,
        )
    };
    let direct = trusted_anchors_der
        .iter()
        .any(|cert| inspect_trust_anchor_der(cert, now).is_some() && verifies(cert).is_some());
    let chained = untrusted_issuer_chain_der.first().is_some_and(|cert| {
        verifies(cert).is_some()
            && verify_crl_issuer_chain_to_trusted_anchor(
                untrusted_issuer_chain_der,
                trusted_anchors_der,
                active_crls_der,
                now_u64,
            )
    });
    if !direct && !chained {
        return None;
    }
    crl_info(crl_der, &list)
}

fn crl_info(crl_der: &[u8], list: &ParsedCrl<'_>) -> Option<VerifiedCrlInfo> {
    let issuer_der_sha256 = aegaeon_crypto::hash::sha256_digest(list.issuer);
    Some(VerifiedCrlInfo {
        issuer_der_sha256,
        issuer_display: format_issuer_summary(list.issuer, &issuer_der_sha256),
        this_update_epoch_secs: i64::try_from(list.this_update).ok()?,
        next_update_epoch_secs: i64::try_from(list.next_update).ok()?,
        crl_number: list.number,
        der_sha256: aegaeon_crypto::hash::sha256_digest(crl_der),
    })
}

pub fn inspect_structural_crl_der(crl_der: &[u8], now: i64) -> Option<VerifiedCrlInfo> {
    let now = u64::try_from(now).ok()?;
    let list = ParsedCrl::parse(crl_der, now)?;
    offline_crls(&[crl_der], now)?;
    crl_info(crl_der, &list)
}

#[cfg(test)]
#[test]
fn directory_string_validates_the_printable_alphabet() {
    for (input, expected) in [
        (&b"\x13\x03A+B"[..], Some(&b"A+B"[..])),
        (b"\x13\x03A@B", None),
        (b"\x13\x03A_B", None),
        (b"\x13\x03A\nB", None),
        (b"\x13\x03A\xc3\xa9", None),
        (b"\x0c\x03A@B", Some(b"A@B")),
        (b"\x16\x03A+B", None),
    ] {
        assert_eq!(Fields::new(input).unwrap().directory_string(), expected);
    }
}
