use super::super::management::local_auth_trust::replica::OfflineLocalAuthTrustInputs;
use super::*;
use crate::local_auth_verifier::{Context, HardwarePolicy, Policy, Qualification};
use crate::policy::local_authentication::{
    validate_local_auth_installation, validate_pub_key_cred_params, LocalAuthenticationPolicy,
};
use aegaeon_pure::local_auth::{cose::Algorithm, mds::Models, policy::LocalAuthPolicy};

pub(super) struct Site<'a> {
    pub state: &'a AppState,
    pub keys: &'a WebAuthnCeremonyKeys,
    pub rp: &'a str,
    pub origin: String,
    pub policy: LocalAuthPolicy,
    pub ext: &'a LocalAuthenticationPolicy,
    algorithms: Vec<Algorithm>,
    pub now: i64,
    pub version: Uuid,
}
impl<'a> Site<'a> {
    pub(super) fn load(state: &'a AppState) -> Result<Self> {
        let keys = state
            .device
            .webauthn_keys
            .as_deref()
            .ok_or(Error::Disabled)?;
        if state.runtime_restart.is_requested() || state.require_subject_namespace().is_err() {
            return Err(Error::Unavailable);
        }
        let policy = state
            .cfg
            .try_effective_local_auth_policy()
            .map_err(|_| Error::Unavailable)?;
        let doc = state
            .management
            .local_auth_runtime_policy
            .as_deref()
            .ok_or(Error::Disabled)?;
        let ext = doc.local_authentication.as_ref().ok_or(Error::Disabled)?;
        if doc
            .try_effective_local_auth_policy()
            .map_err(|_| Error::Unavailable)?
            != policy
        {
            return Err(Error::Unavailable);
        }
        let algorithms = validate_pub_key_cred_params(&ext.pub_key_cred_params)
            .map_err(|_| Error::Unavailable)?;
        let rp = state.runtime_authority.issuer_host();
        validate_local_auth_installation(
            &policy,
            true,
            rp,
            &state.issuer,
            state.management.cfg.management_rp_id.as_deref(),
            state.management.cfg.rc8_totp_sha1_contract_confirmed,
        )
        .map_err(|_| Error::Unavailable)?;
        let origin = url::Url::parse(&state.issuer)
            .map_err(|_| Error::Unavailable)?
            .origin()
            .ascii_serialization();
        let version = state
            .runtime_authority
            .revision()
            .map_err(|_| Error::Unavailable)?
            .active_configuration_version_id();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let site = Self {
            state,
            keys,
            rp,
            origin,
            policy,
            ext,
            algorithms,
            now,
            version,
        };
        if !MODES.iter().any(|m| site.enabled(*m)) {
            return Err(Error::Disabled);
        }
        Ok(site)
    }
    pub(super) fn aad(&self) -> Vec<u8> {
        format!(
            "aegaeon/webauthn/v1/{}/{}/{}/{}",
            self.keys.selection.deployment_id(),
            self.keys.selection.generation(),
            self.state.environment_id,
            self.state.issuer
        )
        .into_bytes()
    }
    pub(super) fn store(&self) -> Result<PostgresChallenges> {
        PostgresChallenges::new(
            self.state.db_pool.clone(),
            self.keys.selection,
            self.state.environment_id,
        )
        .map_err(|_| Error::Unavailable)
    }
    pub(super) async fn csrf(&self) -> Result<String> {
        self.state
            .device
            .local_auth_csrf_store
            .clone()
            .try_generate_async()
            .await
            .map_err(|_| Error::Unavailable)
    }
    pub(super) fn enabled(&self, m: Mode) -> bool {
        self.policy.is_profile_enabled(m.profile())
    }
    pub(super) fn acr(&self, m: Mode, acr: Option<&str>) -> Result<Option<String>> {
        if !self.enabled(m) {
            return Err(Error::Invalid);
        }
        super::super::auth_session_flow::local_profile_session_acr(&self.policy, m.profile(), acr)
            .map_err(|_| Error::Invalid)
    }
    pub(super) fn rp_hash(&self) -> [u8; 32] {
        aegaeon_crypto::hash::sha256_digest(self.rp.as_bytes())
    }
    // Fetch before taking any account locks. Missing optional inputs only
    // disqualify routes that actually need hardware evidence.
    pub(super) async fn for_availability(
        &self,
        inputs: Option<OfflineLocalAuthTrustInputs>,
    ) -> Option<OfflineLocalAuthTrustInputs> {
        if inputs.is_none() && self.enabled(Mode::Hardware) {
            trust(self.state).await.ok()
        } else {
            inputs
        }
    }
    pub(super) fn verify<T>(
        &self,
        inputs: Option<&OfflineLocalAuthTrustInputs>,
        p: &Pending,
        id: [u8; 16],
        check: impl FnOnce(&Context<'_>) -> Result<T>,
    ) -> Result<T> {
        let mode = match p.step {
            Step::Authenticate { mode, .. } | Step::Register { mode, .. } => mode,
            _ => return Err(Error::Invalid),
        };
        if !self.enabled(mode) {
            return Err(Error::Invalid);
        }
        let binding = p.binding(self)?;
        macro_rules! verify {
            ($policy:expr) => {
                check(&Context {
                    binding,
                    challenge: &p.challenge,
                    require_uv: !mode.password(),
                    allowed_algorithms: &self.algorithms,
                    now: self.now,
                    policy: $policy,
                })
            };
        }
        if mode.hardware() {
            self.with_hardware(inputs.ok_or(Error::Unavailable)?, id, |hw| {
                verify!(Policy::RequireHardware(hw))
            })
        } else if let Some(trusted) = inputs {
            trusted
                .with_verified_attestation_trust(|_, trust| verify!(Policy::Ordinary(trust)))
                .map_err(|_| Error::Unavailable)?
        } else {
            // Assertions and none/self attestation need no trust roots.
            // An unexpected certificate chain cannot validate against this set.
            verify!(Policy::Ordinary(crate::local_auth_verifier::Trust {
                roots: &[],
                crls: &[]
            }))
        }
    }

    pub(super) fn with_hardware<T>(
        &self,
        inputs: &OfflineLocalAuthTrustInputs,
        id: [u8; 16],
        apply: impl FnOnce(HardwarePolicy<'_>) -> Result<T>,
    ) -> Result<T> {
        let allow = self
            .policy
            .hardware
            .allowed_aaguids
            .iter()
            .copied()
            .collect::<Vec<_>>();
        let deny = self
            .policy
            .hardware
            .denied_aaguids
            .iter()
            .copied()
            .collect::<Vec<_>>();
        inputs
            .with_verified_hardware_trust(|snapshot, trust| {
                let digest = snapshot.digest();
                let qualification = Qualification {
                    model: id,
                    digest,
                    non_exportable: self.keys.qualified(&id, &digest),
                };
                apply(HardwarePolicy {
                    models: Models {
                        allow: &allow,
                        deny: &deny,
                    },
                    snapshot: &snapshot,
                    qualification: &qualification,
                    attestation_crls: trust.crls,
                })
            })
            .map_err(|_| Error::Unavailable)?
    }
}
