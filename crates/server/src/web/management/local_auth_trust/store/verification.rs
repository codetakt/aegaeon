//! Reauthenticate persisted inputs before any serving replica consumes them.
use super::{encode_digest_hex, EnvironmentTrustBundle, LocalAuthTrustPurpose, RawCrlRow};
use crate::local_auth_verifier::{
    crl_reaches_anchor, inspect_and_authenticate_crl_der, inspect_structural_crl_der,
    inspect_trust_anchor_der, Snapshot, Trust, VerifiedCrlInfo,
};

pub(super) fn validate_state_metadata(bundle: &EnvironmentTrustBundle) -> Result<(), &'static str> {
    let state = &bundle.state;
    if state.revision < 1 {
        return Err("Invalid trust revision");
    }
    match (
        &bundle.active_mds,
        &state.active_mds_digest,
        state.active_mds_serial,
    ) {
        (None, None, None) => Ok(()),
        (Some(mds), Some(digest), Some(serial))
            if mds.active
                && mds.serial == serial
                && &mds.sha256_digest == digest
                && serial > 0
                && serial <= state.mds_max_serial =>
        {
            Ok(())
        }
        _ => Err("Active MDS state and snapshot row disagree"),
    }
}

fn validate_crl(
    row: &RawCrlRow,
    roots: &[&[u8]],
    crls: &[&[u8]],
    now: i64,
) -> Result<(), &'static str> {
    let chain: Vec<&[u8]> = row.issuer_chain_der.iter().map(Vec::as_slice).collect();
    let verified = inspect_and_authenticate_crl_der(&row.crl_der, roots, &chain, crls, now)
        .ok_or("Stored offline CRL fails current issuer chain or signature verification")?;
    check_metadata(row, &verified)
}

fn check_metadata(row: &RawCrlRow, verified: &VerifiedCrlInfo) -> Result<(), &'static str> {
    if row.crl_number != verified.crl_number
        || row.this_update_epoch_secs != verified.this_update_epoch_secs
        || row.next_update_epoch_secs != verified.next_update_epoch_secs
        || row.issuer_der_sha256 != encode_digest_hex(&verified.issuer_der_sha256)
        || row.issuer_display != verified.issuer_display
        || row.sha256_digest != encode_digest_hex(&verified.der_sha256)
    {
        return Err("Stored CRL metadata disagrees with authenticated DER");
    }
    Ok(())
}

pub(super) fn validate_mds_crls(
    bundle: &EnvironmentTrustBundle,
    now: i64,
) -> Result<(), &'static str> {
    let roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    let rows = bundle.active_crls_for(LocalAuthTrustPurpose::Mds);
    let crls: Vec<&[u8]> = rows.iter().map(|c| c.crl_der.as_slice()).collect();
    for row in rows {
        validate_crl(row, &roots, &crls, now)?;
    }
    Ok(())
}

// A root can disappear after a model is blocked, removed or re-keyed.
// Indeterminate linkage and any remaining path require full verification.
fn unreachable(row: &RawCrlRow, roots: &[&[u8]]) -> bool {
    roots.iter().all(|root| {
        crl_reaches_anchor(
            &row.crl_der,
            row.this_update_epoch_secs,
            &row.issuer_chain_der,
            root,
        ) == Some(false)
    })
}

// Inspection only. A failed bundle must never grant trust via these rows.
// Keep the same reachability predicate as the serving verifier, even when
// another CRL has expired and full validation cannot return a usable set.
pub(super) fn monitored_crls(bundle: &EnvironmentTrustBundle, now: i64) -> Vec<&RawCrlRow> {
    let extra = super::extract_verified_mds_authority_certs(
        bundle,
        LocalAuthTrustPurpose::Attestation,
        now,
    );
    let mut roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Attestation)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    roots.extend(extra.iter().map(Vec::as_slice));
    bundle
        .active_crls
        .iter()
        .filter(|row| row.purpose == LocalAuthTrustPurpose::Mds || !unreachable(row, &roots))
        .collect()
}

/// Validate every current list without relying on expired lists for
/// coverage. If the JWS itself is stale, only pinned roots can supply trust.
/// The subset is local to this check and is never returned to consumers.
pub(super) fn valid_partial_repair(bundle: &EnvironmentTrustBundle, now: i64) -> bool {
    if validate_state_metadata(bundle).is_err()
        || bundle.active_crls.iter().any(|row| {
            row.next_update_epoch_secs <= now
                && inspect_structural_crl_der(&row.crl_der, row.this_update_epoch_secs)
                    .is_none_or(|info| check_metadata(row, &info).is_err())
        })
    {
        return false;
    }
    let mut current = bundle.clone();
    current
        .active_crls
        .retain(|row| row.next_update_epoch_secs > now);
    if current
        .active_mds
        .as_ref()
        .is_some_and(|m| m.next_update_epoch_secs <= now)
        || current
            .active_crls_for(LocalAuthTrustPurpose::Mds)
            .is_empty()
    {
        current.active_mds = None;
        current.state.active_mds_digest = None;
        current.state.active_mds_serial = None;
    }
    validate_environment_trust_bundle(&current, now).is_ok()
}

/// Return only CRLs usable at this instant. Preserve stored rows for rollback
/// protection and replica fingerprints, even after a model status takes effect.
pub(crate) fn validate_environment_trust_bundle(
    bundle: &EnvironmentTrustBundle,
    now: i64,
) -> Result<Vec<&RawCrlRow>, &'static str> {
    validate_state_metadata(bundle)?;
    for anchor in bundle.anchors.iter().filter(|a| a.status == "ACTIVE") {
        let verified = inspect_trust_anchor_der(&anchor.certificate_der, now)
            .ok_or("An active pinned trust anchor is invalid or expired")?;
        if anchor.sha256_digest != super::sha256_hex(&anchor.certificate_der)
            || anchor.subject_der_sha256 != encode_digest_hex(&verified.subject_der_sha256)
            || anchor.spki_der_sha256 != encode_digest_hex(&verified.spki_der_sha256)
            || anchor.not_before_epoch_secs != verified.not_before_epoch_secs
            || anchor.not_after_epoch_secs != verified.not_after_epoch_secs
        {
            return Err("Stored trust anchor metadata disagrees with DER");
        }
    }
    // MDS trust comes only from explicitly configured anchors. Certificates in
    // a JWS signing chain never become additional trust anchors.
    validate_mds_crls(bundle, now)?;
    let mds_roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    let mds_crls: Vec<&[u8]> = bundle
        .active_crls_for(LocalAuthTrustPurpose::Mds)
        .into_iter()
        .map(|c| c.crl_der.as_slice())
        .collect();
    let snapshot = match &bundle.active_mds {
        None => None,
        Some(mds) => {
            if mds_roots.is_empty() || mds_crls.is_empty() {
                return Err("Active MDS requires pinned anchors and authenticated offline CRLs");
            }
            let snapshot = Snapshot::verify(
                &mds.compact_jws,
                mds.serial.saturating_sub(1),
                now,
                Trust {
                    roots: &mds_roots,
                    crls: &mds_crls,
                },
            )
            .ok_or("Stored MDS fails current offline verification")?;
            if snapshot.serial() != mds.serial
                || encode_digest_hex(&snapshot.digest()) != mds.sha256_digest
                || snapshot.next_update_epoch_secs() != mds.next_update_epoch_secs
                || snapshot.model_count() != mds.model_count as usize
            {
                return Err("Stored MDS metadata disagrees with authenticated payload");
            }
            Some(snapshot)
        }
    };
    let mut attestation_roots: Vec<&[u8]> = bundle
        .active_anchors_for(LocalAuthTrustPurpose::Attestation)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    if let Some(snapshot) = &snapshot {
        attestation_roots.extend(snapshot.attestation_roots());
    }
    let mut rows = Vec::new();
    for row in bundle.active_crls_for(LocalAuthTrustPurpose::Attestation) {
        if unreachable(row, &attestation_roots) {
            let info = inspect_structural_crl_der(&row.crl_der, row.this_update_epoch_secs)
                .ok_or("Invalid inactive CRL")?;
            check_metadata(row, &info)?;
        } else {
            rows.push(row);
        }
    }
    // Never use an excluded list to authenticate another issuer.
    let crls: Vec<&[u8]> = rows.iter().map(|c| c.crl_der.as_slice()).collect();
    for row in &rows {
        validate_crl(row, &attestation_roots, &crls, now)?;
    }
    rows.extend(bundle.active_crls_for(LocalAuthTrustPurpose::Mds));
    Ok(rows)
}
