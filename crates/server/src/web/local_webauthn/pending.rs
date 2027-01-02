use super::*;
use crate::organizations::lifecycle::Selection;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub(super) const COOKIE: &str = "__Host-aegaeon_webauthn";
const TTL: i64 = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Installation {
    key: String,
    deployment_id: Uuid,
    generation: Uuid,
    #[serde(default)]
    qualified_models: Vec<QualifiedModel>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct QualifiedModel {
    aaguid: Uuid,
    snapshot_sha256: [u8; 32],
}
/// Shared installation secret and independently qualified model pins.
pub struct WebAuthnCeremonyKeys {
    key: Zeroizing<[u8; 32]>,
    pub(super) selection: Selection,
    models: Vec<QualifiedModel>,
}
impl WebAuthnCeremonyKeys {
    /// Absence disables WebAuthn. Each recovery generation must use fresh
    /// installation material shared by all replicas of that generation.
    ///
    /// # Errors
    /// Returns an opaque configuration error for malformed material.
    pub fn from_env() -> std::result::Result<Option<Self>, &'static str> {
        const BAD: &str = "invalid WebAuthn ceremony configuration";
        match std::env::var("AEGAEON_WEBAUTHN_CEREMONY_KEYS") {
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(BAD),
            Ok(raw) => Self::parse(&Zeroizing::new(raw)).map(Some).ok_or(BAD),
        }
    }
    fn parse(raw: &str) -> Option<Self> {
        let mut input: Installation = serde_json::from_str(raw).ok()?;
        let bytes = URL_SAFE_NO_PAD.decode(&input.key).map(Zeroizing::new);
        input.key.zeroize();
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(bytes.ok()?.as_slice().try_into().ok()?);
        if input.qualified_models.len() > 256 || key.as_slice() == [0u8; 32] {
            return None;
        }
        Some(Self {
            key,
            selection: Selection::new(input.deployment_id, input.generation).ok()?,
            models: input.qualified_models,
        })
    }
    pub(super) fn qualified(&self, id: &[u8; 16], digest: &[u8; 32]) -> bool {
        self.models
            .iter()
            .any(|m| m.aaguid.as_bytes() == id && m.snapshot_sha256 == *digest)
    }
    #[cfg(test)]
    pub(super) fn qualify(&mut self, aaguid: Uuid, snapshot_sha256: [u8; 32]) {
        self.models.push(QualifiedModel {
            aaguid,
            snapshot_sha256,
        });
    }
    #[cfg(test)]
    pub(in crate::web) async fn fixture_for(
        pool: &sqlx::PgPool,
    ) -> crate::web::test_support::TestResult<Self> {
        let (deployment, generation) = sqlx::query_as::<_, (Uuid, Uuid)>(
            "SELECT deployment_id, generation FROM aegaeon_lifecycle.current WHERE singleton",
        )
        .fetch_optional(pool)
        .await?
        .unwrap_or_else(|| (Uuid::new_v4(), Uuid::new_v4()));
        Self::parse(
            &serde_json::json!({
                "key":aegaeon_crypto::rand::random_base64url(32),
                "deploymentId":deployment,"generation":generation
            })
            .to_string(),
        )
        .ok_or_else(|| "invalid test WebAuthn installation".into())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    Passkey,
    SecurityKey,
    Hardware,
    HardwarePassword,
}
impl Mode {
    pub(super) fn password(self) -> bool {
        matches!(self, Self::SecurityKey | Self::HardwarePassword)
    }
    pub(super) fn hardware(self) -> bool {
        matches!(self, Self::Hardware | Self::HardwarePassword)
    }
    pub(super) fn profile(self) -> Profile {
        match self {
            Self::Passkey => Profile::PasskeyUv,
            Self::SecurityKey => Profile::PasswordPlusSecurityKey,
            Self::Hardware | Self::HardwarePassword => Profile::AttestedHardwareKey,
        }
    }
    pub(super) fn parse(s: &str) -> Result<Self> {
        match s {
            "passkey" => Ok(Self::Passkey),
            "security_key" => Ok(Self::SecurityKey),
            "hardware" => Ok(Self::Hardware),
            "hardware_password" => Ok(Self::HardwarePassword),
            _ => Err(Error::Invalid),
        }
    }
}
#[derive(Serialize, Deserialize)]
pub(super) enum Step {
    Entry,
    Authenticate { mode: Mode, manage: bool },
    Manage,
    Register { mode: Mode, replace: Option<Uuid> },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub step: Step,
    pub proof: Option<Authority>,
    pub started: i64,
    pub primary_time: Option<i64>,
    pub browser: Uuid,
    pub challenge: [u8; 32],
    pub csrf: String,
    pub original: String,
    pub return_to: Option<String>,
    pub acr: Option<String>,
    pub configuration: Uuid,
    pub trust_revision: Option<i64>,
}

impl Pending {
    pub(super) fn proof(&self) -> Result<&Authority> {
        self.proof.as_ref().ok_or(Error::Invalid)
    }
    pub(super) fn transaction(&self, site: &Site<'_>) -> Result<Transaction> {
        Ok(Transaction {
            environment: nonzero(site.state.environment_id)?,
            browser: nonzero(self.browser)?,
        })
    }
    pub(super) fn binding<'a>(&self, site: &'a Site<'_>) -> Result<Binding<'a>> {
        let account = || nonzero(self.proof()?.end_user_id());
        let purpose = match self.step {
            Step::Register { .. } => Purpose::Enrollment {
                account: account()?,
                session: nonzero(self.browser)?,
            },
            Step::Authenticate { mode, .. } if mode.password() => Purpose::SecondFactor {
                account: account()?,
                primary: nonzero(self.proof()?.password_factor().ok_or(Error::Invalid)?.0)?,
            },
            Step::Authenticate { .. } => Purpose::DiscoverableSignIn,
            _ => return Err(Error::Invalid),
        };
        Ok(Binding {
            rp_id: site.rp,
            origin: &site.origin,
            purpose,
        })
    }
    pub(super) async fn issue(&mut self, site: &Site<'_>) -> Result<()> {
        self.browser = Uuid::new_v4();
        self.challenge = site
            .store()?
            .issue(self.transaction(site)?, self.binding(site)?, TTL)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    /// The authenticated cookie carries the expected values, not any claim
    /// from the finish body. Context verifies the actual signed bytes later.
    pub(super) async fn consume(&self, site: &Site<'_>) -> Result<()> {
        let b = self.binding(site)?;
        let typ = if matches!(self.step, Step::Register { .. }) {
            "webauthn.create"
        } else {
            "webauthn.get"
        };
        site.store()?
            .consume(self.transaction(site)?, |claim| {
                claim
                    .matches(
                        b,
                        &ClientData {
                            ceremony_type: typ,
                            origin: b.origin,
                            cross_origin: false,
                            top_origin: None,
                            challenge: &self.challenge,
                        },
                    )
                    .then_some(())
            })
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Invalid)
    }
    pub(super) async fn refresh(&mut self, site: &Site<'_>) -> Result<()> {
        self.csrf = site.csrf().await?;
        Ok(())
    }
    pub(super) fn send(&self, site: &Site<'_>, mut response: Response) -> Result<Response> {
        let mut nonce = [0; 12];
        aegaeon_crypto::rand::fill_random(&mut nonce).map_err(|_| Error::Unavailable)?;
        let plain = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Unavailable)?);
        let encrypted = aegaeon_crypto::jwe::encrypt_a256gcm(
            site.keys.key.as_slice(),
            &nonce,
            &plain,
            &site.aad(),
        )
        .map_err(|_| Error::Unavailable)?;
        let value = URL_SAFE_NO_PAD.encode([&nonce[..], &encrypted].concat());
        if value.len() > 3800 {
            return Err(Error::Invalid);
        }
        cookie(&mut response, &value, TTL)?;
        Ok(response)
    }
    pub(super) fn receive(site: &Site<'_>, headers: &HeaderMap) -> Result<Self> {
        if crate::util::single_header_str(headers, "origin")
            .ok()
            .flatten()
            != Some(&site.origin)
            || headers
                .get("sec-fetch-dest")
                .is_some_and(|v| v == "iframe" || v == "frame")
        {
            return Err(Error::Invalid);
        }
        let encoded = super::super::form_helpers::unique_cookie(headers, COOKIE)
            .ok()
            .flatten()
            .ok_or(Error::Invalid)?;
        if encoded.len() > 3800 {
            return Err(Error::Invalid);
        }
        let bytes = decode(&encoded)?;
        let (nonce, cipher) = bytes.split_at_checked(12).ok_or(Error::Invalid)?;
        let mut key = site.keys.key.clone();
        let (cipher, tag) = cipher
            .split_at_checked(cipher.len().checked_sub(16).ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        let plain = Zeroizing::new(
            aegaeon_crypto::jwe::decrypt_a256gcm(key.as_mut(), nonce, cipher, tag, &site.aad())
                .map_err(|_| Error::Invalid)?,
        );
        let pending: Self = serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
        pending.check_fresh(site)?;
        Ok(pending)
    }
    pub(super) fn check_fresh(&self, site: &Site<'_>) -> Result<()> {
        if !(0..TTL).contains(&site.now.saturating_sub(self.started))
            || site.version != self.configuration
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub(super) async fn validate(&self, site: &Site<'_>, token: &str) -> Result<()> {
        if crate::util::constant_time_eq(token.as_bytes(), self.csrf.as_bytes())
            && site
                .state
                .device
                .local_auth_csrf_store
                .clone()
                .try_validate_async(self.csrf.clone())
                .await
                .map_err(|_| Error::Unavailable)?
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
fn nonzero(u: Uuid) -> Result<std::num::NonZeroU128> {
    std::num::NonZeroU128::new(u.as_u128()).ok_or(Error::Invalid)
}
pub(super) fn cookie(r: &mut Response, value: &str, ttl: i64) -> Result<()> {
    r.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={ttl}"
        ))
        .map_err(|_| Error::Invalid)?,
    );
    Ok(())
}
