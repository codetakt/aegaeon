//! Mounted local completion ceremonies per continuation (#581).
//!
//! Password reset and verified-contact configuration admit a stronger
//! Environment policy only when a mounted ceremony can complete that policy.
//! The registry starts with `PasswordOnly` alone, so the pre-#581 guard holds
//! until a ceremony's own mount point registers it after its runtime
//! prerequisites are present. Registration is monotonic for the process.
use crate::management::types::PolicyDocument;
use crate::organizations::AuthorityError;
use aegaeon_pure::local_auth::continuation::{admit_continuation, Continuation, MountedCeremonies};
use aegaeon_pure::local_auth::policy::LocalAuthProfile;
use std::sync::atomic::{AtomicU8, Ordering};

static PASSWORD_RESET: AtomicU8 = AtomicU8::new(MountedCeremonies::PASSWORD_ONLY.mask());
static CONTACT_VERIFICATION: AtomicU8 = AtomicU8::new(MountedCeremonies::PASSWORD_ONLY.mask());

const fn slot(continuation: Continuation) -> &'static AtomicU8 {
    match continuation {
        Continuation::PasswordReset => &PASSWORD_RESET,
        Continuation::ContactVerification => &CONTACT_VERIFICATION,
    }
}

/// Profiles currently mounted for `continuation`.
#[must_use]
pub fn mounted(continuation: Continuation) -> MountedCeremonies {
    MountedCeremonies::from_mask(slot(continuation).load(Ordering::Acquire))
}

/// Record that `profile` can complete `continuation` on this runtime. Call it
/// only from the ceremony's mount point, after its keys and stores exist.
pub(crate) fn register(continuation: Continuation, profile: LocalAuthProfile) {
    slot(continuation).fetch_or(profile.bit(), Ordering::AcqRel);
}

/// A ceremony mount point that may complete a continuation once its runtime
/// prerequisites exist. Each variant maps to exactly one registration so a
/// ceremony slice adds itself with one call at its own mount point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompletionMount {
    /// #576 hosted TOTP sign-in: requires the dedicated TOTP wrapping
    /// keyring. Sign-in only accepts an already enrolled TOTP factor (#576 R2
    /// H-1), so a reset followed by TOTP sign-in is a real second factor.
    LocalTotp,
    /// #577 hosted security-key sign-in (password + WebAuthn): requires the
    /// WebAuthn ceremony installation keys (`AEGAEON_WEBAUTHN_CEREMONY_KEYS`)
    /// that enable the hosted `/auth/webauthn` ceremony (#577 L-6).
    LocalSecurityKey,
}

impl CompletionMount {
    const fn registration(self) -> (Continuation, LocalAuthProfile) {
        match self {
            Self::LocalTotp => (
                Continuation::PasswordReset,
                LocalAuthProfile::PasswordPlusTotp,
            ),
            Self::LocalSecurityKey => (
                Continuation::PasswordReset,
                LocalAuthProfile::PasswordPlusSecurityKey,
            ),
        }
    }

    /// The mask `mounted` would have after this mount point registers; for
    /// tests that must not touch the process-wide registry (F-9).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn applied_to(self, mounted: MountedCeremonies) -> MountedCeremonies {
        mounted.with(self.registration().1)
    }
}

/// Register a mounted completion ceremony for this process.
pub(crate) fn mount(point: CompletionMount) {
    let (continuation, profile) = point.registration();
    register(continuation, profile);
}

/// Mount the TOTP password-reset completion before the active configuration
/// is loaded and validated, so the startup and management guards see the
/// same mounted set as the serving runtime. A malformed keyring fails startup
/// exactly as the serving state would; an absent keyring mounts nothing.
///
/// # Errors
/// Returns the opaque keyring configuration error.
pub(crate) fn mount_local_totp_from_env() -> Result<bool, &'static str> {
    let mounted = crate::web::TotpKeys::from_env()?.is_some();
    if mounted {
        mount(CompletionMount::LocalTotp);
    }
    Ok(mounted)
}

/// Mount the security-key password-reset completion at the same point as
/// [`mount_local_totp_from_env`]. The hosted WebAuthn ceremony is enabled by
/// exactly the keys read here (`WebAuthnCeremonyKeys::from_env`), so the
/// registry and the serving runtime agree; a malformed value fails startup
/// as the serving state would, and an absent value mounts nothing.
///
/// # Errors
/// Returns the opaque WebAuthn ceremony configuration error.
pub(crate) fn mount_local_webauthn_from_env() -> Result<bool, &'static str> {
    let mounted = crate::web::WebAuthnCeremonyKeys::from_env()?.is_some();
    if mounted {
        mount(CompletionMount::LocalSecurityKey);
    }
    Ok(mounted)
}

/// Admit `continuation` under the Environment policy in `policy`.
///
/// The policy is converted with the fail-closed
/// [`PolicyDocument::try_effective_local_auth_policy`]; a conversion failure
/// is refused instead of being replaced by a legacy or deny-all policy
/// (#581 F-2).
///
/// # Errors
/// [`AuthorityError::Invalid`] when the local policy cannot be converted, is
/// invalid, or no mounted profile reaches it; the legacy single-ACR
/// comparison is unchanged.
pub(crate) fn admit(
    policy: &PolicyDocument,
    mounted: MountedCeremonies,
    continuation: Continuation,
) -> Result<(), AuthorityError> {
    let converted = policy.try_effective_local_auth_policy().ok();
    admit_continuation(
        converted.as_ref(),
        &policy.acr_values_supported,
        policy.default_acr.as_deref(),
        policy.local_password_acr.as_deref(),
        mounted,
        continuation,
    )
    .map(|_| ())
    .map_err(|_| AuthorityError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(default_acr: Option<&str>, local_password_acr: Option<&str>) -> PolicyDocument {
        PolicyDocument {
            default_acr: default_acr.map(str::to_string),
            local_password_acr: local_password_acr.map(str::to_string),
            ..PolicyDocument::default()
        }
    }

    // The pre-#581 guard, for both continuations and any mounted set.
    #[test]
    fn legacy_documents_keep_the_previous_guard() {
        let all = LocalAuthProfile::ALL
            .iter()
            .fold(MountedCeremonies::PASSWORD_ONLY, |m, p| m.with(*p));
        for continuation in [
            Continuation::PasswordReset,
            Continuation::ContactVerification,
        ] {
            for mounted in [MountedCeremonies::PASSWORD_ONLY, all] {
                for (default_acr, local, ok) in [
                    (None, None, true),
                    (None, Some("urn:pwd"), true),
                    (Some("urn:pwd"), Some("urn:pwd"), true),
                    (Some("urn:mfa"), Some("urn:pwd"), false),
                    (Some("urn:pwd"), None, false),
                ] {
                    assert_eq!(
                        admit(&document(default_acr, local), mounted, continuation).is_ok(),
                        ok,
                        "{continuation:?} {default_acr:?} {local:?}"
                    );
                }
            }
        }
    }

    fn extended_document(
        configure: impl FnOnce(&mut crate::policy::local_authentication::LocalAuthenticationPolicy),
    ) -> PolicyDocument {
        let mut local = crate::policy::local_authentication::LocalAuthenticationPolicy::default();
        local.profiles.password_only.acr = Some("urn:pwd".into());
        local.profiles.password_plus_totp.enabled = true;
        local.profiles.password_plus_totp.acr = Some("urn:mfa".into());
        local.minimum_profile = Some(
            crate::policy::local_authentication::LocalAuthenticationProfileName::PasswordPlusTotp,
        );
        configure(&mut local);
        PolicyDocument {
            acr_values_supported: vec!["urn:pwd".into(), "urn:mfa".into()],
            default_acr: Some("urn:mfa".into()),
            local_password_acr: Some("urn:pwd".into()),
            local_authentication: Some(local),
            ..PolicyDocument::default()
        }
    }

    // F-2: a document whose conversion fails is refused for every mounted set.
    #[test]
    fn unconvertible_local_policy_is_refused_fail_closed() {
        let broken = extended_document(|local| {
            local.hardware.allowed_aaguids = vec!["not-a-uuid".into()];
        });
        assert!(broken.try_effective_local_auth_policy().is_err());
        let all = LocalAuthProfile::ALL
            .iter()
            .fold(MountedCeremonies::PASSWORD_ONLY, |m, p| m.with(*p));
        for continuation in [
            Continuation::PasswordReset,
            Continuation::ContactVerification,
        ] {
            for mounted in [MountedCeremonies::PASSWORD_ONLY, all] {
                assert!(matches!(
                    admit(&broken, mounted, continuation),
                    Err(AuthorityError::Invalid)
                ));
            }
        }
    }

    // F-5 with explicit masks (F-9): the TOTP mount point is the only thing
    // that opens PasswordReset under an MFA minimum; contact verification is
    // not registered by it.
    #[test]
    fn totp_mount_point_opens_mfa_password_reset_only() {
        let document = extended_document(|_| {});
        let before = MountedCeremonies::PASSWORD_ONLY;
        let after = CompletionMount::LocalTotp.applied_to(before);
        assert!(admit(&document, before, Continuation::PasswordReset).is_err());
        assert!(admit(&document, after, Continuation::PasswordReset).is_ok());
        assert_eq!(
            CompletionMount::LocalTotp.registration(),
            (
                Continuation::PasswordReset,
                LocalAuthProfile::PasswordPlusTotp
            )
        );
        assert_eq!(
            CompletionMount::LocalSecurityKey.registration(),
            (
                Continuation::PasswordReset,
                LocalAuthProfile::PasswordPlusSecurityKey
            )
        );
        // A security-key mount does not satisfy a TOTP-only enabled set.
        let security_key = CompletionMount::LocalSecurityKey.applied_to(before);
        assert!(admit(&document, security_key, Continuation::PasswordReset).is_err());
    }

    // #581 A-M2: a test-only child selector kept outside the `AEGAEON_`
    // namespace, so it is never mistaken for a server setting.
    const MOUNT_CHILD: &str = "TEST_581_WEBAUTHN_MOUNT_CHILD";
    const WEBAUTHN_KEYS: &str = "AEGAEON_WEBAUTHN_CEREMONY_KEYS";

    // #577 L-6: the startup mount point registers the security-key reset
    // completion exactly when the WebAuthn ceremony keys are configured. The
    // process-wide registry is exercised only in child processes (F-9).
    #[test]
    fn webauthn_keys_mount_security_key_password_reset_completion() {
        let valid = serde_json::json!({
            "key": aegaeon_crypto::rand::random_base64url(32),
            "deploymentId": uuid::Uuid::new_v4(),
            "generation": uuid::Uuid::new_v4(),
        })
        .to_string();
        let exe = std::env::current_exe().expect("test binary");
        for (mode, value) in [
            ("present", Some(valid.as_str())),
            ("absent", None),
            ("malformed", Some("{\"key\":\"AAAA\"}")),
        ] {
            let mut child = std::process::Command::new(&exe);
            child
                .args([
                    "local_auth_ceremonies::tests::webauthn_mount_child",
                    "--exact",
                    "--ignored",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(MOUNT_CHILD, mode)
                .env_remove(WEBAUTHN_KEYS);
            if let Some(value) = value {
                child.env(WEBAUTHN_KEYS, value);
            }
            let output = child.output().expect("child test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success()
                    && stdout.contains("1 passed")
                    && stdout.contains(&format!("webauthn-mount-child checked {mode}")),
                "{mode}: {stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    #[ignore = "child process of webauthn_keys_mount_security_key_password_reset_completion"]
    fn webauthn_mount_child() {
        let Ok(mode) = std::env::var(MOUNT_CHILD) else {
            return;
        };
        let before = mounted(Continuation::PasswordReset);
        assert_eq!(before, MountedCeremonies::PASSWORD_ONLY);
        let result = mount_local_webauthn_from_env();
        let after = mounted(Continuation::PasswordReset);
        match mode.as_str() {
            "present" => {
                assert_eq!(result, Ok(true));
                assert_eq!(after, CompletionMount::LocalSecurityKey.applied_to(before));
                assert!(after.contains(LocalAuthProfile::PasswordPlusSecurityKey));
            }
            "absent" => {
                assert_eq!(result, Ok(false));
                assert_eq!(after, before);
            }
            "malformed" => {
                assert!(result.is_err());
                assert_eq!(after, before);
            }
            other => panic!("unknown child mode {other}"),
        }
        assert_eq!(
            mounted(Continuation::ContactVerification),
            MountedCeremonies::PASSWORD_ONLY
        );
        // The parent requires this line: a child that never saw the
        // selector returns early and must not count as a checked mode.
        println!("webauthn-mount-child checked {mode}");
    }
}
