//! Operator-supplied FIDO Metadata Service compact JWS. No URL resolution.
//! Snapshot fields are private. Recheck time and revocation on every use.
use super::{
    certificate::{self, PublicKey},
    Trust,
};
use aegaeon_crypto::{hash::sha256_digest, signature};
use aegaeon_pure::local_auth::{
    attestation::{MAX_CERTS, MAX_CERT_BYTES},
    cose::Algorithm,
    mds::{self, Aaguid, Status},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use uuid::Uuid;

const MAX_BLOB: usize = 32 * 1024 * 1024;
const MAX_HEADER: usize = 192 * 1024;
const MAX_MODELS: usize = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    x5c: Vec<String>,
    typ: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    legal_header: String,
    no: u64,
    next_update: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    aaguid: Option<String>,
    metadata_statement: Option<Statement>,
    status_reports: Vec<Report>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    aaguid: Option<String>,
    #[serde(default)]
    attestation_types: Vec<String>,
    #[serde(default)]
    attestation_root_certificates: Vec<String>,
    #[serde(default)]
    key_protection: Vec<String>,
    authenticator_get_info: Option<Info>,
}

#[derive(Deserialize)]
struct Info {
    aaguid: Option<String>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    status: String,
    effective_date: Option<String>,
}

struct Model {
    roots: Vec<Vec<u8>>,
    reports: Vec<(Status, i64)>,
    hardware: bool,
}

impl Model {
    fn status_allows(&self, now: i64) -> bool {
        self.reports.iter().any(|(_, start)| *start <= now) && !self.blocked(now)
    }

    fn blocked(&self, now: i64) -> bool {
        self.reports
            .iter()
            .any(|(status, start)| status.blocks(*start, now))
    }
}

pub(super) struct Evidence<'a> {
    pub roots: Vec<&'a [u8]>,
    pub protected: bool,
    pub current: bool,
}

pub struct Snapshot<'a> {
    serial: u64,
    digest: [u8; 32],
    until: i64,
    activated: i64,
    signing_chain: Vec<Vec<u8>>,
    trust: Trust<'a>,
    models: BTreeMap<Aaguid, Model>,
    owners: Option<BTreeMap<certificate::AnchorId, Option<Aaguid>>>,
}

fn certificates(encoded: &[String], limit: usize) -> Option<Vec<Vec<u8>>> {
    if encoded.is_empty() || encoded.len() > limit {
        return None;
    }
    encoded
        .iter()
        .map(|s| {
            let cert = STANDARD.decode(s).ok()?;
            (!cert.is_empty() && cert.len() <= MAX_CERT_BYTES).then_some(cert)
        })
        .collect()
}

fn slices(input: &[Vec<u8>]) -> Vec<&[u8]> {
    input.iter().map(Vec::as_slice).collect()
}

fn model_id(s: &str) -> Option<Aaguid> {
    let id = Uuid::parse_str(s).ok()?;
    (s.eq_ignore_ascii_case(&id.hyphenated().to_string()) && !id.is_nil()).then_some(*id.as_bytes())
}

// Run before filtering by protocol, protection, status or support. A
// missing owner or conflicting claim makes this anchor shared. An unreadable
// inventory cannot establish exclusivity, but does not hide a valid path
// whose leaf carries the model identifier.
fn anchor_owners(entries: &[Entry]) -> Option<BTreeMap<certificate::AnchorId, Option<Aaguid>>> {
    let mut owners = BTreeMap::new();
    for entry in entries {
        let Some(statement) = &entry.metadata_statement else {
            continue;
        };
        let id = entry.aaguid.as_deref().and_then(model_id);
        for encoded in &statement.attestation_root_certificates {
            let anchor = certificate::anchor_id(&STANDARD.decode(encoded).ok()?)?;
            let owner = owners.entry(anchor).or_insert(id);
            if *owner != id {
                *owner = None;
            }
        }
    }
    Some(owners)
}

fn model(id: Aaguid, statement: Statement, reports: Vec<Report>) -> Option<Model> {
    if model_id(statement.aaguid.as_deref()?)? != id
        || reports.is_empty()
        || !statement
            .attestation_types
            .iter()
            .any(|t| t == "basic_full")
    {
        return None;
    }
    let hardware = !statement.key_protection.is_empty()
        && statement
            .key_protection
            .iter()
            .all(|v| matches!(v.as_str(), "hardware" | "tee" | "secure_element"))
        && statement.authenticator_get_info.is_some_and(|info| {
            let uuid = Uuid::from_bytes(id);
            info.aaguid.as_deref().is_some_and(|value| {
                value.eq_ignore_ascii_case(&uuid.simple().to_string())
                    || model_id(value) == Some(id)
            }) && info
                .versions
                .iter()
                .any(|v| matches!(v.as_str(), "FIDO_2_0" | "FIDO_2_1" | "FIDO_2_2"))
        });
    let roots = certificates(&statement.attestation_root_certificates, 64)?;
    let reports = reports
        .into_iter()
        .map(|r| {
            let at = match r.effective_date {
                Some(date) => mds::midnight(&date)?,
                None => i64::MIN,
            };
            // Certificate and firmware exceptions need positive evidence that a
            // key is unaffected. This profile never assumes such an exception.
            Some((Status::parse(&r.status)?, at))
        })
        .collect::<Option<_>>()?;
    Some(Model {
        roots,
        reports,
        hardware,
    })
}

fn jws(key: PublicKey<'_>, alg: &str, input: &[u8], sig: &[u8]) -> Option<()> {
    match (key, alg) {
        (PublicKey::Web(Algorithm::Es256, k), "ES256") => {
            signature::verify_ecdsa_p256_fixed(k, input, sig)
        }
        (PublicKey::Web(Algorithm::Es384, k), "ES384") => {
            signature::verify_ecdsa_p384_fixed(k, input, sig)
        }
        (PublicKey::Rsa(k), "RS256") => signature::verify_rsa_pkcs1_sha256(k, input, sig),
        (PublicKey::Rsa(k), "PS256") => signature::verify_rsa_pss_sha256(k, input, sig),
        _ => return None,
    }
    .ok()
}

/// Dependency inventory for a previously admitted MDS. Never grants trust.
pub(crate) fn mds_reaches_anchor(blob: &[u8], root: &[u8], staged: i64) -> Option<bool> {
    let (header, _) = std::str::from_utf8(blob).ok()?.split_once('.')?;
    if header.len() > MAX_HEADER {
        return None;
    }
    let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    let chain = certificates(&header.x5c, MAX_CERTS)?;
    certificate::signer_reaches_anchor(&chain, root, staged)
}

impl<'a> Snapshot<'a> {
    /// The caller supplies a persistent anti-rollback floor and separate
    /// pinned metadata signing roots. No trust is placed in embedded roots.
    pub fn verify(blob: &[u8], previous: u64, now: i64, trust: Trust<'a>) -> Option<Self> {
        if blob.len() > MAX_BLOB {
            return None;
        }
        let text = std::str::from_utf8(blob).ok()?;
        let (input, signature) = text.rsplit_once('.')?;
        let (header, body) = input.split_once('.')?;
        if header.len() > MAX_HEADER || signature.len() > 1400 || body.contains('.') {
            return None;
        }
        let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
        if header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
            return None;
        }
        let chain = certificates(&header.x5c, MAX_CERTS)?;
        let verified = certificate::verify(
            &slices(&chain),
            trust.roots,
            trust.crls,
            now,
            certificate::Usage::Metadata,
        )?;
        jws(
            verified.key,
            &header.alg,
            input.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).ok()?,
        )?;
        let payload: Payload = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
        let until = mds::midnight(&payload.next_update)?;
        if payload.legal_header.trim().is_empty()
            || payload.entries.len() > MAX_MODELS
            || !mds::current(payload.no, previous, until, now)
        {
            return None;
        }
        let owners = anchor_owners(&payload.entries);
        let mut models = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for entry in payload.entries {
            // Non-FIDO2 entries and unsupported models grant no trust.
            let Some(name) = entry.aaguid else {
                continue;
            };
            let id = model_id(&name)?;
            if !seen.insert(id) {
                return None;
            }
            let Some(statement) = entry.metadata_statement else {
                continue;
            };
            if let Some(model) = model(id, statement, entry.status_reports) {
                models.insert(id, model);
            }
        }
        if models.is_empty() {
            return None;
        }
        Some(Self {
            serial: payload.no,
            digest: sha256_digest(blob),
            until,
            activated: now,
            signing_chain: chain,
            trust,
            models,
            owners,
        })
    }

    /// Replace only the signing CRLs on an already authenticated snapshot.
    /// Consume the old snapshot so a failed refresh cannot silently fall
    /// back to its lists. The pinned roots, BLOB digest and serial stay fixed.
    pub fn refresh_signing_crls<'b>(self, crls: &'b [&'b [u8]], now: i64) -> Option<Snapshot<'b>>
    where
        'a: 'b,
    {
        if now < self.activated || now >= self.until {
            return None;
        }
        let mut refreshed: Snapshot<'b> = self;
        refreshed.trust.crls = crls;
        refreshed.verify_signer(now)?;
        refreshed.activated = now;
        Some(refreshed)
    }

    fn verify_signer(&self, now: i64) -> Option<()> {
        certificate::verify(
            &slices(&self.signing_chain),
            self.trust.roots,
            self.trust.crls,
            now,
            certificate::Usage::Metadata,
        )?;
        Some(())
    }

    pub(super) fn exclusive(&self, anchor: &certificate::AnchorId, id: &Aaguid) -> bool {
        self.owners.as_ref().and_then(|owners| owners.get(anchor)) == Some(&Some(*id))
    }

    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn next_update_epoch_secs(&self) -> i64 {
        self.until
    }
    pub fn model_count(&self) -> usize {
        self.models.len()
    }
    pub fn signing_certificates(&self) -> Vec<&[u8]> {
        slices(&self.signing_chain)
    }
    pub fn attestation_roots(&self) -> Vec<&[u8]> {
        self.models
            .values()
            .filter(|model| model.status_allows(self.activated))
            .flat_map(|model| model.roots.iter().map(Vec::as_slice))
            .collect()
    }

    pub(super) fn evidence(&self, id: &Aaguid, now: i64) -> Option<Evidence<'_>> {
        let model = self.models.get(id)?;
        let current = now >= self.activated && now < self.until && model.status_allows(now);
        self.verify_signer(now)?;
        Some(Evidence {
            roots: slices(&model.roots),
            protected: model.hardware,
            current,
        })
    }
}
