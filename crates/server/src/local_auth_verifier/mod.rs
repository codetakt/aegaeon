//! Shared, offline WebAuthn verification. Supply the current binding and
//! challenge after durable consumption. Account selection, origin approval,
//! credential ownership and atomic counter publication belong to the caller.
mod certificate;
mod metadata;
mod storage;
pub(crate) use certificate::crl_reaches_anchor;
pub use certificate::{
    inspect_and_authenticate_crl_der, inspect_structural_crl_der, inspect_trust_anchor_der,
    VerifiedCrlInfo, VerifiedTrustAnchorInfo,
};
pub(crate) use metadata::mds_reaches_anchor;
pub use metadata::Snapshot;
pub(crate) use storage::{verified_state, with_stored};

use aegaeon_crypto::{hash::sha256_digest, public_key::validate_ec_verification_point, signature};
use aegaeon_pure::local_auth::{
    attestation::{self, Statement},
    auth_data::{self, Ceremony, Credential, Data},
    challenge::{Binding, Purpose},
    client_data,
    cose::{Algorithm, Key},
    flags::BackupState,
    mds::{self, Aaguid, Models},
};
use certificate::PublicKey;

#[derive(Clone, Copy)]
pub struct Trust<'a> {
    pub roots: &'a [&'a [u8]],
    pub crls: &'a [&'a [u8]],
}

/// A separate operator assessment of non-exportability for this model and
/// signed metadata release. Neither a flag nor a keyProtection string suffices.
pub struct Qualification {
    pub model: Aaguid,
    pub digest: [u8; 32],
    pub non_exportable: bool,
}

pub struct HardwarePolicy<'a> {
    pub models: Models<'a>,
    pub snapshot: &'a Snapshot<'a>,
    pub qualification: &'a Qualification,
    pub attestation_crls: &'a [&'a [u8]],
}

pub enum Policy<'a> {
    Ordinary(Trust<'a>),
    RequireHardware(HardwarePolicy<'a>),
}

pub struct Context<'a> {
    pub binding: Binding<'a>,
    pub challenge: &'a [u8; 32],
    pub require_uv: bool,
    /// Credential algorithms offered by this RP in pubKeyCredParams.
    pub allowed_algorithms: &'a [Algorithm],
    pub now: i64,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Conveyance {
    None,
    Direct,
}

/// No public constructor. A receipt is bound to the original RP and exact
/// credential. Recheck its chain and current model status on subsequent use.
pub struct HardwareProvenance<'a> {
    rp_hash: [u8; 32],
    credential: Credential<'a>,
    chain: Vec<&'a [u8]>,
    requested: Conveyance,
    registered_at: i64,
}

impl<'a> HardwareProvenance<'a> {
    pub fn aaguid(&self) -> &Aaguid {
        self.credential.aaguid
    }

    pub fn certificates(&self) -> &[&'a [u8]] {
        &self.chain
    }

    pub fn registered_at(&self) -> i64 {
        self.registered_at
    }

    pub fn requested(&self) -> Conveyance {
        self.requested
    }
}

pub struct Registration<'a> {
    pub credential: Credential<'a>,
    pub state: State,
    pub hardware: Option<HardwareProvenance<'a>>,
}

#[derive(Clone, Copy)]
pub struct State {
    pub counter: u32,
    pub backup: BackupState,
    pub user_verified: bool,
}

impl From<&Data<'_>> for State {
    fn from(data: &Data<'_>) -> Self {
        Self {
            counter: data.counter,
            backup: data.backup,
            user_verified: data.flags & 4 != 0,
        }
    }
}

pub struct Stored<'a> {
    pub id: &'a [u8],
    pub key: Key<'a>,
    pub eligible: bool,
    pub counter: u32,
    pub hardware: Option<&'a HardwareProvenance<'a>>,
}

pub struct Assertion<'a> {
    pub credential_id: &'a [u8],
    pub client_data: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

fn valid_key(algorithm: Algorithm, key: &[u8]) -> bool {
    match algorithm {
        Algorithm::Es256 => validate_ec_verification_point("P-256", key).is_ok(),
        Algorithm::Es384 => validate_ec_verification_point("P-384", key).is_ok(),
        Algorithm::Ed25519 => ffi::valid_ed25519_credential(key),
    }
}

fn verify(algorithm: Algorithm, key: &[u8], message: &[u8], sig: &[u8]) -> Option<()> {
    if sig.len() > attestation::MAX_SIGNATURE || !valid_key(algorithm, key) {
        return None;
    }
    match algorithm {
        Algorithm::Es256 => signature::verify_ecdsa_p256_asn1(key, message, sig).ok(),
        Algorithm::Es384 => signature::verify_ecdsa_p384_asn1(key, message, sig).ok(),
        Algorithm::Ed25519 => {
            ffi::verify_ed25519(ffi::JwsAlg::EdDSA, key, message, sig).then_some(())
        }
    }
}

fn signed(data: &Data<'_>, client: &client_data::Verified<'_>) -> Vec<u8> {
    [data.raw, &sha256_digest(client.raw())].concat()
}

impl HardwarePolicy<'_> {
    /// Use the same receipt bindings during authentication and retirement.
    pub(crate) fn check_stored(
        &self,
        stored: &Stored<'_>,
        rp_hash: [u8; 32],
        now: i64,
    ) -> Option<()> {
        let proof = stored.hardware?;
        if stored.eligible
            || proof.rp_hash != rp_hash
            || proof.credential.id != stored.id
            || proof.credential.key.raw() != stored.key.raw()
        {
            return None;
        }
        self.check(
            certificate::Packed {
                id: proof.aaguid(),
                registered_at: proof.registered_at(),
            },
            proof.certificates(),
            now,
            proof.requested,
            stored.eligible,
        )?;
        Some(())
    }

    fn check<'c>(
        &self,
        packed: certificate::Packed<'_>,
        chain: &[&'c [u8]],
        now: i64,
        requested: Conveyance,
        backup_eligible: bool,
    ) -> Option<PublicKey<'c>> {
        let id = packed.id;
        let metadata = self.snapshot.evidence(id, now)?;
        let leaf = certificate::verify(
            chain,
            &metadata.roots,
            self.attestation_crls,
            now,
            certificate::Usage::Hardware(packed, self.snapshot),
        )?;
        let bound = leaf.has_aaguid || self.snapshot.exclusive(&leaf.anchor, id);
        let qualified = self.qualification.model == *id
            && self.qualification.digest == self.snapshot.digest()
            && self.qualification.non_exportable;
        if !mds::hardware_allowed(
            requested == Conveyance::Direct,
            bound,
            self.models.allows(id),
            backup_eligible,
            metadata.protected,
            qualified,
            metadata.current,
        ) {
            return None;
        }
        Some(leaf.key)
    }
}

impl Context<'_> {
    fn creating(&self) -> bool {
        matches!(
            self.binding.purpose,
            Purpose::Enrollment { .. } | Purpose::RecoveryEnrollment { .. }
        )
    }

    pub fn register<'a>(
        &self,
        client: &[u8],
        object: &'a [u8],
        requested: Conveyance,
    ) -> Option<Registration<'a>> {
        if !self.creating() {
            return None;
        }
        let client = client_data::parse(client)?.verify(self.binding, self.challenge)?;
        let rp_hash = sha256_digest(self.binding.rp_id.as_bytes());
        let object = attestation::parse(object, &rp_hash, self.require_uv)?;
        let credential = object.data.credential?;
        if !self
            .allowed_algorithms
            .contains(&credential.key.algorithm())
        {
            return None;
        }
        let key = credential.key.verification_key();
        if !valid_key(credential.key.algorithm(), &key) {
            return None;
        }
        let message = signed(&object.data, &client);
        let state = State::from(&object.data);
        let hardware = match (&self.policy, object.statement) {
            (Policy::Ordinary(_), Statement::None) => None,
            (
                Policy::Ordinary(_),
                Statement::SelfSigned {
                    algorithm,
                    signature,
                },
            ) => {
                verify(algorithm, &key, &message, signature)?;
                None
            }
            (Policy::RequireHardware(_), Statement::SelfSigned { .. } | Statement::None) => {
                return None
            }
            (
                policy,
                Statement::Full {
                    algorithm,
                    signature,
                    chain,
                },
            ) => {
                let certs = chain.certificates();
                let id = credential.aaguid;
                let packed = certificate::Packed {
                    id,
                    registered_at: self.now,
                };
                let leaf = match policy {
                    Policy::Ordinary(trust) => {
                        certificate::verify(
                            certs,
                            trust.roots,
                            trust.crls,
                            self.now,
                            certificate::Usage::Ordinary(packed),
                        )?
                        .key
                    }
                    Policy::RequireHardware(policy) => {
                        policy.check(packed, certs, self.now, requested, state.backup.eligible)?
                    }
                };
                let PublicKey::Web(actual, bytes) = leaf else {
                    return None;
                };
                if actual != algorithm {
                    return None;
                }
                verify(algorithm, bytes, &message, signature)?;
                match policy {
                    Policy::Ordinary(_) => None,
                    Policy::RequireHardware(_) => Some(HardwareProvenance {
                        requested,
                        registered_at: self.now,
                        rp_hash,
                        credential,
                        chain: certs.to_vec(),
                    }),
                }
            }
        };
        Some(Registration {
            credential,
            state,
            hardware,
        })
    }

    pub fn authenticate(&self, stored: &Stored<'_>, assertion: &Assertion<'_>) -> Option<State> {
        self.authenticate_checked(stored, assertion)?.ok()
    }

    // Report counter failures only for signed assertions. The public
    // verification interface continues to collapse all refusals to None.
    fn authenticate_checked(
        &self,
        stored: &Stored<'_>,
        assertion: &Assertion<'_>,
    ) -> Option<Result<State, aegaeon_pure::local_auth::LocalAuthError>> {
        if self.creating()
            || stored.id != assertion.credential_id
            || !(1..=auth_data::MAX_ID).contains(&stored.id.len())
        {
            return None;
        }
        let client =
            client_data::parse(assertion.client_data)?.verify(self.binding, self.challenge)?;
        let rp_hash = sha256_digest(self.binding.rp_id.as_bytes());
        let data = auth_data::parse(
            assertion.authenticator_data,
            &rp_hash,
            self.require_uv,
            Ceremony::Get {
                eligible: stored.eligible,
                stored: stored.counter,
            },
        );
        let data = match data {
            Ok(data) => data,
            Err(auth_data::Error::Policy(
                reason @ (aegaeon_pure::local_auth::LocalAuthError::CounterExhausted
                | aegaeon_pure::local_auth::LocalAuthError::CounterDidNotAdvance),
            )) => {
                let message = [assertion.authenticator_data, &sha256_digest(client.raw())].concat();
                verify(
                    stored.key.algorithm(),
                    &stored.key.verification_key(),
                    &message,
                    assertion.signature,
                )?;
                self.check_stored_hardware(stored, rp_hash)?;
                return Some(Err(reason));
            }
            Err(_) => return None,
        };
        verify(
            stored.key.algorithm(),
            &stored.key.verification_key(),
            &signed(&data, &client),
            assertion.signature,
        )?;
        self.check_stored_hardware(stored, rp_hash)?;
        Some(Ok(State::from(&data)))
    }
    fn check_stored_hardware(&self, stored: &Stored<'_>, rp_hash: [u8; 32]) -> Option<()> {
        if let Policy::RequireHardware(policy) = &self.policy {
            policy.check_stored(stored, rp_hash, self.now)?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::assert_ordinary_passkey_vectors;
