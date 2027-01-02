use super::*;
use crate::local_auth::policy::ProfileConfig;

const PWD: &str = "urn:test:pwd";
const OTP: &str = "urn:test:otp";
const SK: &str = "urn:test:sk";
const PK: &str = "urn:test:pk";
const HW: &str = "urn:test:hw";

fn all_mounted() -> MountedCeremonies {
    LocalAuthProfile::ALL
        .iter()
        .fold(MountedCeremonies::PASSWORD_ONLY, |m, p| m.with(*p))
}

fn extended(enabled: u8) -> LocalAuthPolicy {
    let pick = |p: LocalAuthProfile, acr: &str| {
        if enabled & p.bit() != 0 {
            ProfileConfig::enabled_with_acr(acr)
        } else {
            ProfileConfig::disabled()
        }
    };
    LocalAuthPolicy {
        password_only: pick(LocalAuthProfile::PasswordOnly, PWD),
        password_plus_totp: pick(LocalAuthProfile::PasswordPlusTotp, OTP),
        password_plus_security_key: pick(LocalAuthProfile::PasswordPlusSecurityKey, SK),
        passkey_uv: pick(LocalAuthProfile::PasskeyUv, PK),
        attested_hardware_key: pick(LocalAuthProfile::AttestedHardwareKey, HW),
        ..LocalAuthPolicy::default()
    }
}

fn bits(profiles: &[LocalAuthProfile]) -> u8 {
    profiles.iter().fold(0, |m, p| m | p.bit())
}

use LocalAuthProfile::{
    AttestedHardwareKey as Hw, PasskeyUv as Pk, PasswordOnly as Pwd, PasswordPlusSecurityKey as Sk,
    PasswordPlusTotp as Otp,
};

// Case 1: a v1 single-ACR password Environment keeps the exact old guard.
#[test]
fn legacy_single_acr_environment_is_unchanged() {
    let legacy = LocalAuthPolicy::legacy_password_only(Some(PWD.into()));
    for continuation in [
        Continuation::PasswordReset,
        Continuation::ContactVerification,
    ] {
        for mounted in [MountedCeremonies::PASSWORD_ONLY, all_mounted()] {
            assert_eq!(
                completion_profiles(&legacy, None, Some(PWD), mounted, continuation),
                Ok(Pwd.bit())
            );
            assert_eq!(
                completion_profiles(&legacy, Some(PWD), Some(PWD), mounted, continuation),
                Ok(Pwd.bit())
            );
            assert_eq!(
                completion_profiles(&legacy, Some(OTP), Some(PWD), mounted, continuation),
                Err(CutoverRefusal::LegacyAcrMismatch)
            );
            assert_eq!(
                completion_profiles(&legacy, Some(PWD), None, mounted, continuation),
                Err(CutoverRefusal::LegacyAcrMismatch)
            );
        }
    }
}

// Before any ceremony registers itself, stronger policies stay refused.
#[test]
fn unmounted_ceremonies_keep_stronger_policies_refused() {
    let mut policy = extended(bits(&[Pwd, Otp]));
    policy.minimum_profile = Some(Otp);
    for continuation in [
        Continuation::PasswordReset,
        Continuation::ContactVerification,
    ] {
        assert_eq!(
            completion_profiles(
                &policy,
                Some(OTP),
                Some(PWD),
                MountedCeremonies::PASSWORD_ONLY,
                continuation
            ),
            Err(CutoverRefusal::NoReachableCompletion)
        );
    }
}

// Case 2: a passkey-only Environment cannot use password reset at all, and a
// reset never creates the first password row.
#[test]
fn passkey_only_environment_refuses_password_reset() {
    let mut policy = extended(bits(&[Pk]));
    policy.passkey.multifactor_eligible = true;
    assert_eq!(
        completion_profiles(
            &policy,
            Some(PK),
            None,
            all_mounted(),
            Continuation::PasswordReset
        ),
        Err(CutoverRefusal::NoReachableCompletion)
    );
    assert_eq!(
        completion_profiles(
            &policy,
            Some(PK),
            None,
            all_mounted(),
            Continuation::ContactVerification
        ),
        Ok(Pk.bit())
    );
    assert!(!reset_permitted(ResetTarget::NoPassword));
    assert!(reset_permitted(ResetTarget::HasPassword));
}

// Case 3: after a reset, required MFA must still be completed; the reset's
// own PasswordOnly result is never a completion profile.
#[test]
fn reset_under_required_mfa_needs_a_mounted_second_factor() {
    let mut policy = extended(bits(&[Pwd, Otp, Sk]));
    policy.minimum_profile = Some(Otp);
    let totp_only = MountedCeremonies::PASSWORD_ONLY.with(Otp);
    assert_eq!(
        completion_profiles(
            &policy,
            Some(OTP),
            Some(PWD),
            totp_only,
            Continuation::PasswordReset
        ),
        Ok(Otp.bit())
    );
    assert_eq!(
        completion_profiles(
            &policy,
            Some(OTP),
            Some(PWD),
            all_mounted(),
            Continuation::PasswordReset
        ),
        Ok(bits(&[Otp, Sk]))
    );
    // A phishing-resistant requirement excludes TOTP even when mounted.
    policy.require_phishing_resistant = true;
    policy.password_plus_totp = ProfileConfig::disabled();
    policy.password_only = ProfileConfig::disabled();
    policy.minimum_profile = None;
    assert_eq!(
        completion_profiles(
            &policy,
            Some(SK),
            None,
            totp_only,
            Continuation::PasswordReset
        ),
        Err(CutoverRefusal::NoReachableCompletion)
    );
    assert_eq!(
        completion_profiles(
            &policy,
            Some(SK),
            None,
            all_mounted(),
            Continuation::PasswordReset
        ),
        Ok(Sk.bit())
    );
}

// Case 4: a role that gains roleDisallowBackupEligible during an in-flight
// step-up is rechecked after the ceremony; a synced passkey no longer passes.
#[test]
fn role_escalation_during_stepup_is_rechecked_after_ceremony() {
    let mut policy = extended(bits(&[Pwd, Otp, Pk]));
    policy.passkey.multifactor_eligible = true;
    let now = 1_000_000;
    let synced = CompletedAuthentication {
        profile: Pk,
        backup_eligible: Some(true),
        auth_time_epoch_secs: now - 5,
    };
    let before = RoleAssurance::default();
    let after = RoleAssurance {
        disallow_backup_eligible: true,
        ..RoleAssurance::default()
    };
    assert!(stepup_completion_accepted(
        &policy,
        synced,
        Some(OTP),
        Some(60),
        now,
        before
    ));
    assert!(!stepup_completion_accepted(
        &policy,
        synced,
        Some(OTP),
        Some(60),
        now,
        after
    ));
    let unknown = CompletedAuthentication {
        backup_eligible: None,
        ..synced
    };
    assert!(!stepup_completion_accepted(
        &policy,
        unknown,
        Some(OTP),
        Some(60),
        now,
        after
    ));
    let device_bound = CompletedAuthentication {
        backup_eligible: Some(false),
        ..synced
    };
    assert!(stepup_completion_accepted(
        &policy,
        device_bound,
        Some(OTP),
        Some(60),
        now,
        after
    ));
    // TOTP has no backup-eligibility concept; a phishing-resistant role rejects it.
    let totp = CompletedAuthentication {
        profile: Otp,
        backup_eligible: None,
        auth_time_epoch_secs: now - 5,
    };
    assert!(stepup_completion_accepted(
        &policy,
        totp,
        Some(OTP),
        None,
        now,
        after
    ));
    let strict = RoleAssurance {
        require_phishing_resistant: true,
        ..after
    };
    assert!(!stepup_completion_accepted(
        &policy,
        totp,
        Some(OTP),
        None,
        now,
        strict
    ));
}

#[test]
fn stepup_completion_respects_acr_and_max_age() {
    let policy = extended(bits(&[Pwd, Otp]));
    let now = 2_000_000;
    let password = CompletedAuthentication {
        profile: Pwd,
        backup_eligible: None,
        auth_time_epoch_secs: now - 10,
    };
    let totp = CompletedAuthentication {
        profile: Otp,
        ..password
    };
    let role = RoleAssurance::default();
    assert!(!stepup_completion_accepted(
        &policy,
        password,
        Some(OTP),
        None,
        now,
        role
    ));
    assert!(stepup_completion_accepted(
        &policy,
        totp,
        Some(OTP),
        Some(10),
        now,
        role
    ));
    assert!(!stepup_completion_accepted(
        &policy,
        totp,
        Some(OTP),
        Some(9),
        now,
        role
    ));
    let future = CompletedAuthentication {
        auth_time_epoch_secs: now + 1,
        ..totp
    };
    assert!(!stepup_completion_accepted(
        &policy,
        future,
        Some(OTP),
        None,
        now,
        role
    ));
    assert!(!stepup_completion_accepted(
        &policy,
        totp,
        Some("urn:unknown"),
        None,
        now,
        role
    ));
}

// Exhaustive over every enabled set, minimum, phishing flag, mounted set and
// required profile: every returned profile is enabled, mounted, satisfies the
// policy, and uses a password for resets; a refusal means none qualifies.
#[test]
fn completion_mask_is_exactly_the_qualifying_profiles() {
    let acr = |p: LocalAuthProfile| match p {
        Pwd => PWD,
        Otp => OTP,
        Sk => SK,
        Pk => PK,
        Hw => HW,
    };
    let mut checked = 0u32;
    for enabled in 1u8..32 {
        for minimum in [None, Some(Otp), Some(Sk), Some(Pk), Some(Hw)] {
            for phishing in [false, true] {
                for mfa_eligible in [false, true] {
                    let mut policy = extended(enabled);
                    policy.minimum_profile = minimum;
                    policy.require_phishing_resistant = phishing;
                    policy.passkey.multifactor_eligible = mfa_eligible;
                    for mounted_mask in 0u8..32 {
                        let mounted = MountedCeremonies::from_mask(mounted_mask);
                        for required in
                            std::iter::once(None).chain(LocalAuthProfile::ALL.map(|p| Some(acr(p))))
                        {
                            for continuation in [
                                Continuation::PasswordReset,
                                Continuation::ContactVerification,
                            ] {
                                checked += 1;
                                let result = completion_profiles(
                                    &policy,
                                    required,
                                    Some(PWD),
                                    mounted,
                                    continuation,
                                );
                                if policy.is_legacy_password_only_mode() {
                                    assert!(matches!(
                                        result,
                                        Ok(1) | Err(CutoverRefusal::LegacyAcrMismatch)
                                    ));
                                    continue;
                                }
                                let expected = LocalAuthProfile::ALL.iter().fold(0u8, |m, p| {
                                    let qualifies = policy.is_profile_enabled(*p)
                                        && mounted.contains(*p)
                                        && (continuation == Continuation::ContactVerification
                                            || uses_password(*p))
                                        && policy.evaluate_achieved_acr(*p, required).is_ok();
                                    if qualifies {
                                        m | p.bit()
                                    } else {
                                        m
                                    }
                                });
                                match result {
                                    Ok(mask) => {
                                        assert_eq!(mask, expected);
                                        assert_ne!(mask, 0);
                                        if continuation == Continuation::PasswordReset {
                                            assert_eq!(mask & (Pk.bit() | Hw.bit()), 0);
                                        }
                                    }
                                    Err(CutoverRefusal::NoReachableCompletion) => {
                                        assert_eq!(expected, 0);
                                    }
                                    Err(other) => panic!("unexpected refusal {other:?}"),
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 100_000);
}

// F-2: a persisted document whose conversion failed is refused, never
// replaced by the legacy password-only policy; an extended policy must also
// validate against the normalized advertised ACR list.
#[test]
fn failed_conversion_and_invalid_extended_policy_are_refused() {
    let supported: Vec<String> = [PWD, OTP, SK, PK, HW].map(String::from).to_vec();
    for continuation in [
        Continuation::PasswordReset,
        Continuation::ContactVerification,
    ] {
        for mounted in [MountedCeremonies::PASSWORD_ONLY, all_mounted()] {
            for default_acr in [None, Some(PWD)] {
                assert_eq!(
                    admit_continuation(
                        None,
                        &supported,
                        default_acr,
                        Some(PWD),
                        mounted,
                        continuation
                    ),
                    Err(CutoverRefusal::InvalidPolicy)
                );
            }
            let legacy = LocalAuthPolicy::legacy_password_only(Some(PWD.into()));
            for default_acr in [None, Some(PWD), Some(OTP)] {
                assert_eq!(
                    admit_continuation(
                        Some(&legacy),
                        &[],
                        default_acr,
                        Some(PWD),
                        mounted,
                        continuation
                    ),
                    completion_profiles(&legacy, default_acr, Some(PWD), mounted, continuation)
                );
            }
        }
        let policy = extended(bits(&[Pwd, Otp]));
        let unadvertised = vec![PWD.to_string()];
        assert_eq!(
            admit_continuation(
                Some(&policy),
                &unadvertised,
                Some(OTP),
                Some(PWD),
                all_mounted(),
                continuation
            ),
            Err(CutoverRefusal::InvalidPolicy)
        );
        let padded = vec![format!(" {PWD} "), format!("{OTP}\t"), String::new()];
        assert_eq!(
            admit_continuation(
                Some(&policy),
                &padded,
                Some(OTP),
                Some(PWD),
                all_mounted(),
                continuation
            ),
            completion_profiles(&policy, Some(OTP), Some(PWD), all_mounted(), continuation)
        );
        assert!(admit_continuation(
            Some(&policy),
            &padded,
            Some(OTP),
            Some(PWD),
            all_mounted(),
            continuation
        )
        .is_ok());
    }
}

// F-3: role assurance comes from the server-resolved role keys; a listed role
// refuses BE=1 and unknown BE for WebAuthn profiles only.
#[test]
fn role_assurance_is_derived_from_server_held_roles() {
    let listed = vec!["org-admin".to_string(), "billing".to_string()];
    assert_eq!(
        role_assurance(["member"], &listed),
        RoleAssurance::default()
    );
    assert_eq!(
        role_assurance(["Org-Admin"], &listed),
        RoleAssurance::default()
    );
    assert_eq!(role_assurance([], &listed), RoleAssurance::default());
    assert_eq!(
        role_assurance(["member", "org-admin"], &[]),
        RoleAssurance::default()
    );
    let escalated = role_assurance(["member", "org-admin"], &listed);
    assert!(escalated.disallow_backup_eligible);
    assert_eq!(escalated.minimum_profile, None);
    assert!(!escalated.require_phishing_resistant);

    let mut policy = extended(bits(&[Pwd, Otp, Sk, Pk, Hw]));
    policy.passkey.multifactor_eligible = true;
    for profile in LocalAuthProfile::ALL {
        for backup_eligible in [None, Some(true), Some(false)] {
            let expected = !uses_webauthn(profile) || backup_eligible == Some(false);
            assert_eq!(
                role_permits(&policy, profile, backup_eligible, escalated),
                expected,
                "{profile:?} {backup_eligible:?}"
            );
            assert!(role_permits(
                &policy,
                profile,
                backup_eligible,
                RoleAssurance::default()
            ));
            let completed = CompletedAuthentication {
                profile,
                backup_eligible,
                auth_time_epoch_secs: 0,
            };
            assert_eq!(
                satisfies_role(&policy, completed, escalated),
                role_permits(&policy, profile, backup_eligible, escalated)
            );
        }
    }
}

// F-4: completion keeps the primary factor's auth_time; max_age=0 is left to
// the gate's fresh re-authentication marker.
#[test]
fn stepup_completion_uses_primary_time_and_defers_zero_max_age() {
    assert_eq!(stepup_completion_max_age(None), None);
    assert_eq!(stepup_completion_max_age(Some(0)), None);
    assert_eq!(stepup_completion_max_age(Some(1)), Some(1));
    assert_eq!(stepup_completion_max_age(Some(300)), Some(300));
    let policy = extended(bits(&[Pwd, Otp]));
    let now = 3_000_000;
    // Password at now-120, TOTP at now: the session's auth_time is now-120.
    let primary = CompletedAuthentication {
        profile: Otp,
        backup_eligible: None,
        auth_time_epoch_secs: now - 120,
    };
    let role = RoleAssurance::default();
    assert!(stepup_completion_accepted(
        &policy,
        primary,
        Some(OTP),
        stepup_completion_max_age(Some(0)),
        now,
        role
    ));
    assert!(stepup_completion_accepted(
        &policy,
        primary,
        Some(OTP),
        stepup_completion_max_age(Some(120)),
        now,
        role
    ));
    assert!(!stepup_completion_accepted(
        &policy,
        primary,
        Some(OTP),
        stepup_completion_max_age(Some(60)),
        now,
        role
    ));
}

// F-5: PasswordReset x PasswordPlusTotp is reachable only once the TOTP
// ceremony is mounted; the WebAuthn hook adds PasswordPlusSecurityKey alone.
#[test]
fn totp_mount_admits_mfa_reset_only_when_mounted() {
    let supported: Vec<String> = [PWD, OTP, SK].map(String::from).to_vec();
    let mut policy = extended(bits(&[Pwd, Otp, Sk]));
    policy.minimum_profile = Some(Otp);
    let admit = |mounted| {
        admit_continuation(
            Some(&policy),
            &supported,
            Some(OTP),
            Some(PWD),
            mounted,
            Continuation::PasswordReset,
        )
    };
    assert_eq!(
        admit(MountedCeremonies::PASSWORD_ONLY),
        Err(CutoverRefusal::NoReachableCompletion)
    );
    assert_eq!(
        admit(MountedCeremonies::PASSWORD_ONLY.with(Otp)),
        Ok(Otp.bit())
    );
    assert_eq!(
        admit(MountedCeremonies::PASSWORD_ONLY.with(Sk)),
        Ok(Sk.bit())
    );
    assert_eq!(
        admit(MountedCeremonies::PASSWORD_ONLY.with(Otp).with(Sk)),
        Ok(bits(&[Otp, Sk]))
    );
    // Mounting TOTP never makes a passkey-only reset reachable (case 2).
    let mut passkey_only = extended(bits(&[Pk]));
    passkey_only.passkey.multifactor_eligible = true;
    assert_eq!(
        admit_continuation(
            Some(&passkey_only),
            &[PK.to_string()],
            Some(PK),
            None,
            MountedCeremonies::PASSWORD_ONLY.with(Otp).with(Sk),
            Continuation::PasswordReset
        ),
        Err(CutoverRefusal::NoReachableCompletion)
    );
}
