//! Strict complete v2 CRL envelope, extensions and serial coverage.
use super::{BitStringRef, Fields, Reader};
use std::collections::BTreeSet;

pub(super) struct ParsedCrl<'a> {
    pub tbs: &'a [u8],
    pub signature_algorithm: &'a [u8],
    pub signature: &'a [u8],
    pub issuer: &'a [u8],
    pub this_update: u64,
    pub next_update: u64,
    pub number: [u8; 20],
    pub revoked: BTreeSet<&'a [u8]>,
}

/// RFC 5280 issuer bound is applied to the DER INTEGER content, including
/// any required sign pad. Reject negative and non-minimal representations.
fn positive_integer(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.is_empty() || bytes.len() > 20 || bytes[0] & 0x80 != 0 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == 0 {
        return (bytes[1] & 0x80 != 0).then_some(&bytes[1..]);
    }
    Some(bytes)
}

fn number(value: &[u8]) -> Option<[u8; 20]> {
    let mut encoded = Fields::new(value)?;
    let value = positive_integer(encoded.pop(2)?)?;
    if !encoded.done() {
        return None;
    }
    let mut number = [0; 20];
    number[20 - value.len()..].copy_from_slice(value);
    Some(number)
}

fn extension<'a>(input: &mut Fields<'a>) -> Option<(&'a [u8], bool, &'a [u8])> {
    let mut item = input.seq()?;
    let oid = item.pop(6)?;
    let critical = if item.0.peek_byte() == Some(1) {
        // DER DEFAULT FALSE must be omitted, not explicitly encoded.
        if !item.0.decode::<bool>().ok()? {
            return None;
        }
        true
    } else {
        false
    };
    let value = item.pop(4)?;
    item.done().then_some((oid, critical, value))
}

fn entry_extensions(raw: &[u8]) -> Option<()> {
    let mut entries = Fields::new(raw)?;
    let mut seen = BTreeSet::new();
    while !entries.done() {
        let (oid, critical, value) = extension(&mut entries)?;
        if !seen.insert(oid) || critical {
            return None;
        }
        let mut value = Fields::new(value)?;
        match oid {
            [0x55, 0x1d, 0x15] => {
                if !matches!(value.pop(0x0a)?, [0..=6 | 9 | 10]) || !value.done() {
                    return None;
                }
            }
            [0x55, 0x1d, 0x18] => {
                // invalidityDate is specifically GeneralizedTime.
                if value.0.peek_byte() != Some(0x18) {
                    return None;
                }
                value.time()?;
                if !value.done() {
                    return None;
                }
            }
            // certificateIssuer would require indirect-CRL semantics.
            [0x55, 0x1d, 0x1d] => return None,
            _ => (),
        }
    }
    Some(())
}

fn crl_extensions(raw: &[u8]) -> Option<[u8; 20]> {
    let mut outer = Fields::new(raw)?;
    let mut entries = outer.seq()?;
    if !outer.done() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut crl_number = None;
    while !entries.done() {
        let (oid, critical, value) = extension(&mut entries)?;
        if !seen.insert(oid) {
            return None;
        }
        match oid {
            [0x55, 0x1d, 0x14] if !critical => crl_number = Some(number(value)?),
            // A complete, direct CRL only; neither delta nor IDP/indirect
            // semantics are supported by this offline trust contract.
            [0x55, 0x1d, 0x1b | 0x1c] => return None,
            _ if critical => return None,
            _ => (),
        }
    }
    crl_number
}

impl<'a> ParsedCrl<'a> {
    /// Extract only the issuer to select this hop's coverage. This never
    /// authenticates a CRL; matching entries still undergo full parsing.
    pub fn issuer(der: &'a [u8]) -> Option<&'a [u8]> {
        if der.is_empty() || der.len() > 4 * 1024 * 1024 {
            return None;
        }
        let mut outer = Fields::new(der)?;
        let mut signed = outer.seq()?;
        if !outer.done() {
            return None;
        }
        let mut tbs = signed.seq()?;
        if tbs.pop(2)? != [1] {
            return None;
        }
        tbs.pop(0x30)?;
        tbs.pop(0x30)
    }

    pub fn parse(der: &'a [u8], now: u64) -> Option<Self> {
        if der.is_empty() || der.len() > 4 * 1024 * 1024 {
            return None;
        }
        let mut outer = Fields::new(der)?;
        let mut signed = outer.seq()?;
        if !outer.done() {
            return None;
        }
        let tbs_der = signed.0.tlv_bytes().ok()?;
        let signature_algorithm = signed.pop(0x30)?;
        let signature = signed.0.decode::<BitStringRef<'_>>().ok()?.as_bytes()?;
        if !signed.done() {
            return None;
        }
        let mut tbs = Fields::new(tbs_der)?.seq()?;
        if tbs.pop(2)? != [1] || tbs.pop(0x30)? != signature_algorithm {
            return None;
        }
        let issuer = tbs.pop(0x30)?;
        let this_update = tbs.time()?;
        let next_update = tbs.time()?;
        if next_update <= this_update || now < this_update || now >= next_update {
            return None;
        }
        let mut revoked = BTreeSet::new();
        if tbs.0.peek_byte() == Some(0x30) {
            let mut entries = tbs.seq()?;
            while !entries.done() {
                let mut entry = entries.seq()?;
                let serial = entry.pop(2)?;
                positive_integer(serial)?;
                if !revoked.insert(serial) {
                    return None;
                }
                entry.time()?;
                if !entry.done() {
                    entry_extensions(entry.pop(0x30)?)?;
                }
                if !entry.done() {
                    return None;
                }
            }
        }
        let number = crl_extensions(tbs.pop(0xa0)?)?;
        if !tbs.done() {
            return None;
        }
        Some(Self {
            tbs: tbs_der,
            signature_algorithm,
            signature,
            issuer,
            this_update,
            next_update,
            number,
            revoked,
        })
    }
}
