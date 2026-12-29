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
            _ => (),
        }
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
        let mut tbs = Fields::tbs(der)?;
        if tbs.pop(2)? != [1] {
            return None;
        }
        tbs.pop(0x30)?;
        // One current, complete CRL per issuer. Never let an earlier list
        // mask a later revocation. Reject future thisUpdate as well.
        if !issuers.insert(tbs.pop(0x30)?) || now < tbs.time()? || now >= tbs.time()? {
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
