use super::*;

fn all_five_policy(passkey_mfa: bool) -> (LocalAuthPolicy, Vec<String>) {
    let supported = vec![
        "urn:aegaeon:acr:pwd".to_string(),
        "urn:aegaeon:acr:totp".to_string(),
        "urn:aegaeon:acr:sec-key".to_string(),
        "urn:aegaeon:acr:passkey".to_string(),
        "urn:aegaeon:acr:hw".to_string(),
    ];
    let policy = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:pwd"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:totp"),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:sec-key"),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:passkey"),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:hw"),
        passkey: PasskeyPolicy {
            multifactor_eligible: passkey_mfa,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    (policy, supported)
}

#[test]
fn default_policy_is_fail_closed_and_disables_all_new_profiles() {
    let policy = LocalAuthPolicy::default();
    assert!(policy.password_only.enabled);
    assert!(policy.password_only.acr.is_none());
    assert!(!policy.password_plus_totp.enabled);
    assert!(!policy.password_plus_security_key.enabled);
    assert!(!policy.passkey_uv.enabled);
    assert!(!policy.attested_hardware_key.enabled);
    assert!(!policy.has_extended_profiles_enabled());
    assert!(!policy.require_phishing_resistant);
    assert!(policy.minimum_profile.is_none());
    assert!(!policy.totp.allow_sha1_compatibility);
    assert!(!policy.passkey.multifactor_eligible);
    assert!(!policy.passkey.disallow_backup_eligible);
    assert!(policy.hardware.disallow_backup_eligible);
    assert!(policy.hardware.allowed_aaguids.is_empty());
    assert!(policy.hardware.denied_aaguids.is_empty());
    assert!(!policy.recovery_lockout.acknowledge_no_recovery_path);
    assert_eq!(policy.validate(&[]), Ok(()));
}

#[test]
fn five_profile_amr_derivation_matches_rfc_8176_and_never_infers_hwk_pin_fpt() {
    let default_pk = PasskeyPolicy::default();
    let mfa_pk = PasskeyPolicy {
        multifactor_eligible: true,
        disallow_backup_eligible: false,
    };
    let strict_pk = PasskeyPolicy {
        multifactor_eligible: true,
        disallow_backup_eligible: true,
    };

    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasswordOnly, default_pk)
            .unwrap()
            .to_strings(),
        vec!["pwd"]
    );
    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasswordPlusTotp, default_pk)
            .unwrap()
            .to_strings(),
        vec!["pwd", "otp", "mfa"]
    );
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::PasswordPlusSecurityKey { assertion_up: true },
            default_pk
        )
        .unwrap()
        .to_strings(),
        vec!["pwd", "user", "mfa"]
    );
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::PasswordPlusSecurityKey {
                assertion_up: false
            },
            default_pk
        ),
        Err(AmrDerivationError::UserPresenceRequired)
    );

    // Passkey UV: BE=0 alone never confers hwk or mfa.
    let single_passkey = PasskeyEvidence {
        registration_up: true,
        registration_uv: true,
        assertion_up: true,
        assertion_uv: true,
        backup_eligible: false,
    };
    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasskeyUv(single_passkey), default_pk)
            .unwrap()
            .to_strings(),
        vec!["user"]
    );
    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasskeyUv(single_passkey), mfa_pk)
            .unwrap()
            .to_strings(),
        vec!["user", "mfa"]
    );

    // Backup-eligible passkey is rejected when disallow_backup_eligible=true.
    let synced_passkey = PasskeyEvidence {
        backup_eligible: true,
        ..single_passkey
    };
    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasskeyUv(synced_passkey), strict_pk),
        Err(AmrDerivationError::BackupEligibleDisallowed)
    );
    assert_eq!(
        derive_local_amr(LocalAuthEvidence::PasskeyUv(single_passkey), strict_pk)
            .unwrap()
            .to_strings(),
        vec!["user", "mfa"]
    );

    // Missing registration or assertion UV/UP fails closed.
    for broken in [
        PasskeyEvidence {
            registration_up: false,
            ..single_passkey
        },
        PasskeyEvidence {
            assertion_up: false,
            ..single_passkey
        },
    ] {
        assert_eq!(
            derive_local_amr(LocalAuthEvidence::PasskeyUv(broken), mfa_pk),
            Err(AmrDerivationError::UserPresenceRequired)
        );
    }
    for broken in [
        PasskeyEvidence {
            registration_uv: false,
            ..single_passkey
        },
        PasskeyEvidence {
            assertion_uv: false,
            ..single_passkey
        },
    ] {
        assert_eq!(
            derive_local_amr(LocalAuthEvidence::PasskeyUv(broken), mfa_pk),
            Err(AmrDerivationError::UserVerificationRequired)
        );
    }

    // Attested hardware key requires proven hardware attestation and BE=0.
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: true,
                backup_eligible: false,
                pairing: AttestedHardwarePairing::WithPassword,
            },
            default_pk
        )
        .unwrap()
        .to_strings(),
        vec!["pwd", "hwk", "mfa"]
    );
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: true,
                backup_eligible: false,
                pairing: AttestedHardwarePairing::PasswordlessUv {
                    registration_up: true,
                    registration_uv: true,
                    assertion_up: true,
                    assertion_uv: true,
                },
            },
            default_pk
        )
        .unwrap()
        .to_strings(),
        vec!["hwk", "user", "mfa"]
    );
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: false,
                backup_eligible: false,
                pairing: AttestedHardwarePairing::WithPassword,
            },
            default_pk
        ),
        Err(AmrDerivationError::HardwareAttestationRequired)
    );
    assert_eq!(
        derive_local_amr(
            LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: true,
                backup_eligible: true,
                pairing: AttestedHardwarePairing::WithPassword,
            },
            default_pk
        ),
        Err(AmrDerivationError::BackupEligibleDisallowed)
    );
}

#[test]
fn fixed_partial_order_satisfies_lattice_axioms_and_orthogonal_capabilities() {
    for passkey_mfa in [false, true] {
        for &a in &LocalAuthProfile::ALL {
            assert!(a.dominates(a, passkey_mfa), "reflexivity");
            for &b in &LocalAuthProfile::ALL {
                if a.dominates(b, passkey_mfa) && b.dominates(a, passkey_mfa) {
                    assert_eq!(a, b, "antisymmetry");
                }
                if a.dominates(b, passkey_mfa) {
                    if b.is_phishing_resistant() {
                        assert!(a.is_phishing_resistant(), "phishing resistance monotone");
                    }
                    if b.emits_mfa(passkey_mfa) {
                        assert!(a.emits_mfa(passkey_mfa), "mfa claim monotone");
                    }
                }
                for &c in &LocalAuthProfile::ALL {
                    if a.dominates(b, passkey_mfa) && b.dominates(c, passkey_mfa) {
                        assert!(a.dominates(c, passkey_mfa), "transitivity");
                    }
                }
            }
        }

        // Security key and passkey_uv remain mutually incomparable peers.
        assert!(!LocalAuthProfile::PasswordPlusSecurityKey
            .dominates(LocalAuthProfile::PasskeyUv, passkey_mfa));
        assert!(!LocalAuthProfile::PasskeyUv
            .dominates(LocalAuthProfile::PasswordPlusSecurityKey, passkey_mfa));

        // Conditional dominance of passkey_uv over password_plus_totp.
        assert_eq!(
            LocalAuthProfile::PasskeyUv.dominates(LocalAuthProfile::PasswordPlusTotp, passkey_mfa),
            passkey_mfa
        );

        // TOTP never satisfies a phishing-resistant requirement.
        assert!(!LocalAuthProfile::PasswordPlusTotp.satisfies_requirement(
            LocalAuthProfile::PasswordPlusTotp,
            true,
            passkey_mfa
        ));
        assert!(!LocalAuthProfile::PasswordPlusTotp.satisfies_requirement(
            LocalAuthProfile::PasswordOnly,
            true,
            passkey_mfa
        ));
    }
}

#[test]
fn validation_enforces_injective_acr_mapping_and_supported_values() {
    let (policy, supported) = all_five_policy(false);
    assert_eq!(policy.validate(&supported), Ok(()));

    // Duplicate ACR across enabled profiles rejected fail-closed.
    let mut dup = policy.clone();
    dup.password_plus_security_key = ProfileConfig::enabled_with_acr("urn:aegaeon:acr:totp");
    assert_eq!(
        dup.validate(&supported),
        Err(LocalPolicyValidationError::DuplicateProfileAcr {
            first: LocalAuthProfile::PasswordPlusTotp,
            second: LocalAuthProfile::PasswordPlusSecurityKey,
            acr: "urn:aegaeon:acr:totp".to_string(),
        })
    );
    // Unvalidated duplicate config also fails closed at evaluation time.
    assert!(!dup.acr_satisfies("urn:aegaeon:acr:totp", "urn:aegaeon:acr:totp"));
    assert!(dup.profile_for_acr("urn:aegaeon:acr:totp").is_none());

    // Missing from acr_values_supported rejected.
    let partial_supported = supported[..4].to_vec();
    assert_eq!(
        policy.validate(&partial_supported),
        Err(LocalPolicyValidationError::UnadvertisedProfileAcr {
            profile: LocalAuthProfile::AttestedHardwareKey,
            acr: "urn:aegaeon:acr:hw".to_string(),
        })
    );
    assert!(matches!(
        policy.validate(&[]),
        Err(LocalPolicyValidationError::UnadvertisedProfileAcr { .. })
    ));

    // Missing ACR on an enabled profile when extended profiles are active.
    let mut missing = policy.clone();
    missing.password_only = ProfileConfig {
        enabled: true,
        acr: None,
    };
    assert_eq!(
        missing.validate(&supported),
        Err(LocalPolicyValidationError::MissingProfileAcr(
            LocalAuthProfile::PasswordOnly
        ))
    );

    // Blank / whitespace ACR rejected.
    let mut blank = policy.clone();
    blank.passkey_uv = ProfileConfig::enabled_with_acr("urn:bad value");
    assert!(matches!(
        blank.validate(&supported),
        Err(LocalPolicyValidationError::InvalidProfileAcr {
            profile: LocalAuthProfile::PasskeyUv,
            ..
        })
    ));

    // Phishing-resistant policy rejects enabled phishable profiles.
    let mut pr_conflict = policy.clone();
    pr_conflict.require_phishing_resistant = true;
    assert_eq!(
        pr_conflict.validate(&supported),
        Err(
            LocalPolicyValidationError::PhishingResistantPolicyAllowsPhishableProfile(
                LocalAuthProfile::PasswordOnly
            )
        )
    );

    // Hardware-only must disallow backup eligibility.
    let mut bad_hw = policy.clone();
    bad_hw.hardware.disallow_backup_eligible = false;
    assert_eq!(
        bad_hw.validate(&supported),
        Err(LocalPolicyValidationError::HardwareMustDisallowBackupEligible)
    );
}

#[test]
fn acr_satisfaction_and_achieved_acr_emission_respect_partial_order_and_legacy_mode() {
    // Legacy single-ACR password-only Environment preserves exact-match behavior.
    let legacy = LocalAuthPolicy::legacy_password_only(Some("urn:pwd".to_string()));
    assert_eq!(legacy.validate(&["urn:pwd".to_string()]), Ok(()));
    assert!(legacy.acr_satisfies("urn:pwd", "urn:pwd"));
    assert!(!legacy.acr_satisfies("urn:pwd", "urn:mfa"));
    assert_eq!(
        legacy.evaluate_achieved_acr(LocalAuthProfile::PasswordOnly, Some("urn:pwd")),
        Ok(Some("urn:pwd"))
    );
    assert_eq!(
        legacy.evaluate_achieved_acr(LocalAuthProfile::PasswordOnly, Some("urn:mfa")),
        Err(LocalAcrError::RequestedAcrNotSatisfied)
    );

    // Extended five-profile Environment (passkey_uv NOT multifactor-eligible).
    let (policy, _) = all_five_policy(false);
    // Stronger local profile satisfies weaker ACR and returns ACTUALLY ACHIEVED ACR.
    assert_eq!(
        policy.evaluate_achieved_acr(
            LocalAuthProfile::AttestedHardwareKey,
            Some("urn:aegaeon:acr:pwd")
        ),
        Ok(Some("urn:aegaeon:acr:hw"))
    );
    assert_eq!(
        policy.evaluate_achieved_acr(
            LocalAuthProfile::PasswordPlusSecurityKey,
            Some("urn:aegaeon:acr:totp")
        ),
        Ok(Some("urn:aegaeon:acr:sec-key"))
    );
    // Non-MFA passkey cannot satisfy TOTP ACR.
    assert!(!policy.acr_satisfies("urn:aegaeon:acr:passkey", "urn:aegaeon:acr:totp"));
    assert_eq!(
        policy.evaluate_achieved_acr(LocalAuthProfile::PasskeyUv, Some("urn:aegaeon:acr:totp")),
        Err(LocalAcrError::RequestedAcrNotSatisfied)
    );
    // Unmapped external ACR fails closed even for attested hardware key.
    assert!(!policy.acr_satisfies("urn:aegaeon:acr:hw", "urn:upstream:gold"));

    // With passkey_uv marked multifactor-eligible, it dominates TOTP and emits its own achieved ACR.
    let (policy_mfa, _) = all_five_policy(true);
    assert!(policy_mfa.acr_satisfies("urn:aegaeon:acr:passkey", "urn:aegaeon:acr:totp"));
    assert_eq!(
        policy_mfa.evaluate_achieved_acr(LocalAuthProfile::PasskeyUv, Some("urn:aegaeon:acr:totp")),
        Ok(Some("urn:aegaeon:acr:passkey"))
    );
    // Still incomparable with password_plus_security_key.
    assert!(!policy_mfa.acr_satisfies("urn:aegaeon:acr:passkey", "urn:aegaeon:acr:sec-key"));
    assert!(!policy_mfa.acr_satisfies("urn:aegaeon:acr:sec-key", "urn:aegaeon:acr:passkey"));
}

#[test]
fn policy_relaxation_classifier_distinguishes_initial_enablement_tightening_and_relaxation() {
    let legacy = LocalAuthPolicy::legacy_password_only(Some("urn:pwd".to_string()));
    assert!(!is_policy_relaxation(&legacy, &legacy));

    // Initial enablement from disabled default (with or without acknowledge_no_recovery_path) is NOT a relaxation.
    let mut initial_totp = legacy.clone();
    initial_totp.password_plus_totp = ProfileConfig::enabled_with_acr("urn:totp");
    initial_totp.recovery_lockout.acknowledge_no_recovery_path = true;
    assert!(!is_policy_relaxation(&legacy, &initial_totp));

    // Opting into legacy SHA-1 TOTP IS a relaxation.
    let mut sha1_totp = initial_totp.clone();
    sha1_totp.totp.allow_sha1_compatibility = true;
    assert!(is_policy_relaxation(&legacy, &sha1_totp));
    assert!(is_policy_relaxation(&initial_totp, &sha1_totp));

    // Tightening from {pwd, totp} to {totp} is NOT a relaxation; reversing it IS.
    let mut totp_only = initial_totp.clone();
    totp_only.password_only = ProfileConfig::disabled();
    assert!(!is_policy_relaxation(&initial_totp, &totp_only));
    assert!(is_policy_relaxation(&totp_only, &initial_totp));

    // Adding passkey_uv under TOTP-only (whether mfa=false or elevating mfa=true) IS a relaxation.
    let mut totp_plus_passkey = totp_only.clone();
    totp_plus_passkey.passkey_uv = ProfileConfig::enabled_with_acr("urn:passkey");
    assert!(is_policy_relaxation(&totp_only, &totp_plus_passkey));
    let mut totp_plus_passkey_mfa = totp_plus_passkey.clone();
    totp_plus_passkey_mfa.passkey.multifactor_eligible = true;
    assert!(is_policy_relaxation(&totp_only, &totp_plus_passkey_mfa));

    // Phishing-resistant policies: strict tightening passkey_uv -> attested_hardware_key is NOT a relaxation.
    let mut passkey_only = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        require_phishing_resistant: true,
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: true,
        },
        ..LocalAuthPolicy::default()
    };
    let mut hw_only = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:hw"),
        require_phishing_resistant: true,
        ..LocalAuthPolicy::default()
    };
    hw_only.hardware.allowed_aaguids.insert([1u8; 16]);
    assert!(!is_policy_relaxation(&passkey_only, &hw_only));

    // Broadening accepted factors under active phishing-resistant policy IS a relaxation.
    let mut hw_plus_passkey = hw_only.clone();
    hw_plus_passkey.passkey_uv = ProfileConfig::enabled_with_acr("urn:passkey");
    assert!(is_policy_relaxation(&hw_only, &hw_plus_passkey));
    let mut pr_off = hw_only.clone();
    pr_off.require_phishing_resistant = false;
    assert!(is_policy_relaxation(&hw_only, &pr_off));

    // Relaxing passkey disallow_backup_eligible IS a relaxation.
    let mut passkey_allow_be = passkey_only.clone();
    passkey_allow_be.passkey.disallow_backup_eligible = false;
    assert!(is_policy_relaxation(&passkey_only, &passkey_allow_be));

    // Elevating passkey_uv to multifactor_eligible once passkey_uv is active IS a relaxation.
    let mut passkey_mfa = passkey_only.clone();
    passkey_mfa.passkey.multifactor_eligible = true;
    assert!(is_policy_relaxation(&passkey_only, &passkey_mfa));
    // Removing eligibility also requires gating when every old accepted
    // ceremony guaranteed MFA, even though the PasskeyUv tag is unchanged.
    assert!(is_policy_relaxation(&passkey_mfa, &passkey_only));

    // AAGUID allowlist expansion & denylist removal are relaxations; shrinking allowlist / adding deny are NOT.
    let mut hw_more_aaguid = hw_only.clone();
    hw_more_aaguid.hardware.allowed_aaguids.insert([2u8; 16]);
    assert!(is_policy_relaxation(&hw_only, &hw_more_aaguid));
    assert!(!is_policy_relaxation(&hw_more_aaguid, &hw_only));

    let mut hw_denied = hw_only.clone();
    hw_denied.hardware.denied_aaguids.insert([9u8; 16]);
    assert!(!is_policy_relaxation(&hw_only, &hw_denied));
    assert!(is_policy_relaxation(&hw_denied, &hw_only));

    // Weakening recovery / lockout bounds IS a relaxation; tightening is NOT.
    passkey_only.recovery_lockout.max_failed_attempts = 5;
    let mut weaker_attempts = passkey_only.clone();
    weaker_attempts.recovery_lockout.max_failed_attempts = 6;
    assert!(is_policy_relaxation(&passkey_only, &weaker_attempts));
    assert!(!is_policy_relaxation(&weaker_attempts, &passkey_only));

    let mut shorter_lockout = passkey_only.clone();
    shorter_lockout.recovery_lockout.lockout_duration_secs = 300;
    assert!(is_policy_relaxation(&passkey_only, &shorter_lockout));

    let mut longer_permit = passkey_only.clone();
    longer_permit.recovery_lockout.recovery_permit_ttl_secs = 900;
    assert!(is_policy_relaxation(&passkey_only, &longer_permit));

    let mut longer_recovery_session = passkey_only.clone();
    longer_recovery_session
        .recovery_lockout
        .recovery_session_ttl_secs = 172_800;
    assert!(is_policy_relaxation(
        &passkey_only,
        &longer_recovery_session
    ));
    assert!(!is_policy_relaxation(
        &longer_recovery_session,
        &passkey_only
    ));

    // Widening TOTP skew window IS a relaxation; narrowing to 0 is NOT.
    let mut strict_totp = totp_only.clone();
    strict_totp.totp.skew_steps = 0;
    assert!(!is_policy_relaxation(&totp_only, &strict_totp));
    assert!(is_policy_relaxation(&strict_totp, &totp_only));
}

#[test]
fn policy_relaxation_detects_acr_swaps_and_reassignments_to_weaker_or_incomparable_profiles() {
    // 1. Direct ACR swap between PasswordOnly and PasswordPlusTotp (Codex H-1).
    let two_profile = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:mfa"),
        ..LocalAuthPolicy::default()
    };
    let swapped_two = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:mfa"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:pwd"),
        ..LocalAuthPolicy::default()
    };
    let supported_two = vec!["urn:pwd".to_string(), "urn:mfa".to_string()];
    assert_eq!(two_profile.validate(&supported_two), Ok(()));
    assert_eq!(swapped_two.validate(&supported_two), Ok(()));
    assert!(is_policy_relaxation(&two_profile, &swapped_two));

    // 2. Direct ACR swap between PasswordOnly and AttestedHardwareKey (Claude H-1).
    let mut low_high = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:low"),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:high"),
        ..LocalAuthPolicy::default()
    };
    low_high.hardware.allowed_aaguids.insert([7u8; 16]);
    let mut swapped_low_high = low_high.clone();
    swapped_low_high.password_only = ProfileConfig::enabled_with_acr("urn:high");
    swapped_low_high.attested_hardware_key = ProfileConfig::enabled_with_acr("urn:low");
    assert!(is_policy_relaxation(&low_high, &swapped_low_high));

    // 3. Disabling a stronger profile while reusing its ACR on a weaker profile
    //    even when overall effective minimum profile increases (pwd+hw -> passkey_uv).
    let mut delete_hw_reuse_on_passkey = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:high"),
        attested_hardware_key: ProfileConfig::disabled(),
        ..LocalAuthPolicy::default()
    };
    delete_hw_reuse_on_passkey
        .hardware
        .allowed_aaguids
        .insert([7u8; 16]);
    assert!(is_policy_relaxation(&low_high, &delete_hw_reuse_on_passkey));

    // 4. Reassigning an ACR between mutually incomparable profiles (sec-key -> passkey_uv).
    let sec_key_policy = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:step2"),
        ..LocalAuthPolicy::default()
    };
    let passkey_reassigned = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:step2"),
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(&sec_key_policy, &passkey_reassigned));

    // 5. Two-step disable-then-steal: ACR retained on disabled strong profile
    //    in `old` cannot be reassigned to PasswordOnly without flagging relaxation.
    let disabled_hw_with_acr = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:low"),
        attested_hardware_key: ProfileConfig {
            enabled: false,
            acr: Some("urn:high".to_string()),
        },
        ..LocalAuthPolicy::default()
    };
    let stolen_high = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:high"),
        attested_hardware_key: ProfileConfig::disabled(),
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(&disabled_hw_with_acr, &stolen_high));

    // 6. Single-ACR expansion and upward tightening with a FRESH ACR string are NOT relaxations,
    //    whereas reusing an old weaker ACR string on a stronger profile IS flagged so existing
    //    ACR-only sessions are not retroactively upgraded without #315 step-up (Claude N-1).
    let legacy = LocalAuthPolicy::legacy_password_only(Some("urn:pwd".to_string()));
    assert!(!is_policy_relaxation(&legacy, &two_profile));
    let tightened_fresh_acr = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_totp: ProfileConfig::disabled(),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:sec-key"),
        ..LocalAuthPolicy::default()
    };
    assert!(!is_policy_relaxation(&two_profile, &tightened_fresh_acr));
    let reused_totp_acr_on_seckey = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_totp: ProfileConfig::disabled(),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:mfa"),
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(
        &two_profile,
        &reused_totp_acr_on_seckey
    ));
}

#[test]
fn policy_relaxation_catches_cross_mode_minimum_shift_upward_acr_reuse_and_duplicate_slots() {
    // 1. Codex Round 2 High: MFA eligibility true -> false combined with
    //    minimum_profile PasswordPlusTotp -> PasskeyUv drops MFA requirement
    //    on valid policies and MUST be classified as a relaxation.
    let supported_totp_pk = vec!["urn:totp".to_string(), "urn:passkey".to_string()];
    let old_mfa_min_totp = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        passkey: PasskeyPolicy {
            multifactor_eligible: true,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    let new_non_mfa_min_passkey = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        minimum_profile: Some(LocalAuthProfile::PasskeyUv),
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    assert_eq!(old_mfa_min_totp.validate(&supported_totp_pk), Ok(()));
    assert_eq!(new_non_mfa_min_passkey.validate(&supported_totp_pk), Ok(()));
    assert!(is_policy_relaxation(
        &old_mfa_min_totp,
        &new_non_mfa_min_passkey
    ));

    // Same cross-mode loss of MFA guarantee when minimum_profile is None and
    // TOTP-only (with passkey.multifactor_eligible=true) is replaced by single-factor PasskeyUv.
    let old_totp_only_mfa_mode = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        passkey: PasskeyPolicy {
            multifactor_eligible: true,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    let new_single_passkey_only = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    assert_eq!(old_totp_only_mfa_mode.validate(&supported_totp_pk), Ok(()));
    assert_eq!(new_single_passkey_only.validate(&supported_totp_pk), Ok(()));
    assert!(is_policy_relaxation(
        &old_totp_only_mfa_mode,
        &new_single_passkey_only
    ));

    // Non-regression: lowering passkey.multifactor_eligible true -> false while
    // retaining minimum_profile = PasswordPlusTotp (and disabling PasskeyUv) is pure tightening.
    let tightened_keep_totp_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        passkey_uv: ProfileConfig::disabled(),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    assert_eq!(tightened_keep_totp_min.validate(&supported_totp_pk), Ok(()));
    assert!(!is_policy_relaxation(
        &old_mfa_min_totp,
        &tightened_keep_totp_min
    ));

    // Kani-discovered valid-policy edge case: even when neither PasskeyUv nor
    // PasswordPlusTotp is enabled in `old` (only PasswordPlusSecurityKey is
    // enabled, with minimum_profile = PasswordPlusTotp and multifactor_eligible = false),
    // flipping multifactor_eligible false -> true widens what satisfies the active
    // PasswordPlusTotp minimum_profile and MUST be classified as a relaxation.
    let supported_seckey = vec!["urn:seckey".to_string()];
    let old_seckey_with_totp_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:seckey"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    let mut new_seckey_elevating_passkey_mfa = old_seckey_with_totp_min.clone();
    new_seckey_elevating_passkey_mfa
        .passkey
        .multifactor_eligible = true;
    assert_eq!(old_seckey_with_totp_min.validate(&supported_seckey), Ok(()));
    assert_eq!(
        new_seckey_elevating_passkey_mfa.validate(&supported_seckey),
        Ok(())
    );
    assert!(is_policy_relaxation(
        &old_seckey_with_totp_min,
        &new_seckey_elevating_passkey_mfa
    ));

    // 2. Claude Round 2 High N-1: moving an existing ACR string onto a STRONGER
    //    profile would retroactively upgrade existing ACR-only sessions and MUST
    //    be classified as a relaxation.
    let old_legacy_a = LocalAuthPolicy::legacy_password_only(Some("urn:a".to_string()));
    let mut new_hw_reusing_a = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:a"),
        require_phishing_resistant: true,
        ..LocalAuthPolicy::default()
    };
    new_hw_reusing_a.hardware.allowed_aaguids.insert([3u8; 16]);
    assert_eq!(old_legacy_a.validate(&["urn:a".to_string()]), Ok(()));
    assert_eq!(new_hw_reusing_a.validate(&["urn:a".to_string()]), Ok(()));
    assert!(is_policy_relaxation(&old_legacy_a, &new_hw_reusing_a));

    let pwd_to_totp_reuse = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd2"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:a"),
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(&old_legacy_a, &pwd_to_totp_reuse));

    let old_totp = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:mfa-token"),
        ..LocalAuthPolicy::default()
    };
    let new_mfa_passkey_reusing_totp = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:mfa-token"),
        passkey: PasskeyPolicy {
            multifactor_eligible: true,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(
        &old_totp,
        &new_mfa_passkey_reusing_totp
    ));

    // 3. Claude Round 2 Low L-1: duplicate enabled ACR mapping in `new` fails closed
    //    even if `is_policy_relaxation` is called prior to `validate()`.
    let unvalidated_dup = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:dup"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:dup"),
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(&old_legacy_a, &unvalidated_dup));
    assert!(!is_policy_relaxation(&unvalidated_dup, &unvalidated_dup));
}

#[test]
fn local_session_satisfies_enforces_minimum_profile_without_requested_acr_and_preserves_legacy() {
    // Legacy single-ACR password Environment: omitted requested_acr remains satisfied,
    // including legacy strings with internal whitespace or control-free spaces.
    let legacy_spaced =
        LocalAuthPolicy::legacy_password_only(Some("urn:legacy level 1".to_string()));
    assert_eq!(
        legacy_spaced.validate(&["urn:legacy level 1".to_string()]),
        Ok(())
    );
    assert!(legacy_spaced.local_session_satisfies(None, None));
    assert!(legacy_spaced.local_session_satisfies(Some("urn:legacy level 1"), None));
    assert!(legacy_spaced
        .local_session_satisfies(Some("urn:legacy level 1"), Some("urn:legacy level 1")));
    assert!(!legacy_spaced.local_session_satisfies(None, Some("urn:legacy level 1")));

    // Environment with PasswordOnly + PasswordPlusTotp enabled and minimum_profile = PasswordPlusTotp (Codex H-2).
    let min_totp = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        ..LocalAuthPolicy::default()
    };
    assert_eq!(
        min_totp.validate(&["urn:pwd".to_string(), "urn:totp".to_string()]),
        Ok(())
    );
    assert!(!min_totp.local_session_satisfies(Some("urn:pwd"), None));
    assert!(!min_totp.local_session_satisfies(None, None));
    assert!(min_totp.local_session_satisfies(Some("urn:totp"), None));

    // Unvalidated single-profile policy with unsatisfiable minimum_profile also fails closed.
    let invalid_min = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        ..LocalAuthPolicy::default()
    };
    assert!(!invalid_min.acr_satisfies("urn:pwd", "urn:pwd"));
    assert!(!invalid_min.local_session_satisfies(Some("urn:pwd"), None));

    // TOTP and recovery TTL bounds validation.
    let mut bad_totp = LocalAuthPolicy::default();
    bad_totp.totp.digits = 8;
    assert_eq!(
        bad_totp.validate(&[]),
        Err(LocalPolicyValidationError::InvalidTotpParameters)
    );
    let mut bad_skew = LocalAuthPolicy::default();
    bad_skew.totp.skew_steps = 2;
    assert_eq!(
        bad_skew.validate(&[]),
        Err(LocalPolicyValidationError::InvalidTotpParameters)
    );
    let mut bad_session_ttl = LocalAuthPolicy::default();
    bad_session_ttl.recovery_lockout.recovery_session_ttl_secs = 600;
    assert_eq!(
        bad_session_ttl.validate(&[]),
        Err(LocalPolicyValidationError::InvalidRecoveryLockoutBounds)
    );
    let mut permit_exceeds_session = LocalAuthPolicy::default();
    permit_exceeds_session
        .recovery_lockout
        .recovery_session_ttl_secs = 900;
    permit_exceeds_session
        .recovery_lockout
        .recovery_permit_ttl_secs = 901;
    assert_eq!(
        permit_exceeds_session.validate(&[]),
        Err(LocalPolicyValidationError::InvalidRecoveryLockoutBounds)
    );
}

#[test]
fn local_bound_session_and_in_place_acr_rename_prevent_two_step_retire_and_reuse_upgrade() {
    // Claude Round 3 N-1': retiring "urn:a" across P0 -> P1 -> P2 and reusing
    // "urn:a" on attested_hardware_key:
    // 1. In-place rename P0 (pwd="urn:a") -> P1 (pwd="urn:b") is flagged as a
    //    relaxation (while initial ACR assignment from legacy None is not).
    let p0 = LocalAuthPolicy::legacy_password_only(Some("urn:a".to_string()));
    let p1_renamed = LocalAuthPolicy::legacy_password_only(Some("urn:b".to_string()));
    let mut p2_hw_reusing_a = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:b"),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:a"),
        ..LocalAuthPolicy::default()
    };
    p2_hw_reusing_a.hardware.allowed_aaguids.insert([5u8; 16]);
    assert_eq!(p0.validate(&["urn:a".to_string()]), Ok(()));
    assert_eq!(p1_renamed.validate(&["urn:b".to_string()]), Ok(()));
    assert_eq!(
        p2_hw_reusing_a.validate(&["urn:a".to_string(), "urn:b".to_string()]),
        Ok(())
    );
    assert!(is_policy_relaxation(&p0, &p1_renamed));

    let legacy_none = LocalAuthPolicy::legacy_password_only(None);
    let initial_expanded = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        ..LocalAuthPolicy::default()
    };
    assert!(!is_policy_relaxation(&legacy_none, &initial_expanded));

    // 2. Typed `local_bound_session_satisfies` rejects the old password session
    //    holding `session_acr = Some("urn:a")` across ALL variants:
    //    - P2 (pwd="urn:b", hw="urn:a")
    //    - P1_totp_only ({totp="urn:b"}) -> P2_totp_hw ({totp="urn:b", hw="urn:a"})
    //    - Direct #315-approved P0 -> P2_hw_only ({hw="urn:a", require_phishing_resistant=true})
    assert!(p0.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        Some("urn:a")
    ));
    assert!(!p2_hw_reusing_a.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        Some("urn:a")
    ));
    assert!(!p2_hw_reusing_a.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        None
    ));

    let p1_totp_only = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:b"),
        ..LocalAuthPolicy::default()
    };
    let mut p2_totp_hw = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:b"),
        attested_hardware_key: ProfileConfig::enabled_with_acr("urn:a"),
        ..LocalAuthPolicy::default()
    };
    p2_totp_hw.hardware.allowed_aaguids.insert([5u8; 16]);
    assert!(!is_policy_relaxation(&p0, &p1_totp_only));
    assert!(!is_policy_relaxation(&p1_totp_only, &p2_totp_hw));
    assert!(!p1_totp_only.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        None
    ));
    assert!(!p2_totp_hw.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        Some("urn:a")
    ));
    assert!(!p2_totp_hw.local_bound_session_satisfies(
        LocalAuthProfile::PasswordOnly,
        Some("urn:a"),
        None
    ));
}

#[test]
fn non_legacy_password_minimum_requires_advertised_acr_and_effective_tightening_may_clear_minimum()
{
    // Copilot #2: Discovery and empty-ACR exemptions apply ONLY in legacy mode.
    // Setting `minimum_profile = Some(PasswordOnly)` makes the policy non-legacy,
    // requiring a nonempty, advertised ACR mapping on every enabled profile.
    let missing_acr_non_legacy = LocalAuthPolicy {
        minimum_profile: Some(LocalAuthProfile::PasswordOnly),
        ..LocalAuthPolicy::default()
    };
    assert!(!missing_acr_non_legacy.is_legacy_password_only_mode());
    assert_eq!(
        missing_acr_non_legacy.validate(&[]),
        Err(LocalPolicyValidationError::MissingProfileAcr(
            LocalAuthProfile::PasswordOnly
        ))
    );
    assert!(!missing_acr_non_legacy.local_session_satisfies(None, None));
    assert_eq!(
        missing_acr_non_legacy.evaluate_achieved_acr(LocalAuthProfile::PasswordOnly, None),
        Err(LocalAcrError::MissingProfileAcr)
    );

    let unadvertised_non_legacy = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        minimum_profile: Some(LocalAuthProfile::PasswordOnly),
        ..LocalAuthPolicy::default()
    };
    assert_eq!(
        unadvertised_non_legacy.validate(&[]),
        Err(LocalPolicyValidationError::UnadvertisedProfileAcr {
            profile: LocalAuthProfile::PasswordOnly,
            acr: "urn:pwd".to_string(),
        })
    );
    assert_eq!(
        unadvertised_non_legacy.validate(&["urn:pwd".to_string()]),
        Ok(())
    );

    // Copilot #3: Removing `minimum_profile` while disabling weaker profiles so
    // the effective accepted set strictly tightens ({Totp, SecKey} with min=Totp
    // -> {SecKey} with min=None, preserving SecKey's ACR) is NOT a relaxation.
    let supported = vec![
        "urn:pwd".to_string(),
        "urn:totp".to_string(),
        "urn:seckey".to_string(),
        "urn:passkey".to_string(),
    ];
    let totp_and_seckey_with_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:seckey"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        ..LocalAuthPolicy::default()
    };
    let seckey_only_without_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::disabled(),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:seckey"),
        minimum_profile: None,
        ..LocalAuthPolicy::default()
    };
    assert_eq!(totp_and_seckey_with_min.validate(&supported), Ok(()));
    assert_eq!(seckey_only_without_min.validate(&supported), Ok(()));
    assert!(!is_policy_relaxation(
        &totp_and_seckey_with_min,
        &seckey_only_without_min
    ));

    // Conversely, clearing `minimum_profile` while a weaker profile (`PasswordOnly`)
    // stays enabled widens accepted profiles and MUST return true.
    let pwd_and_seckey_with_totp_min = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:seckey"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        ..LocalAuthPolicy::default()
    };
    let pwd_and_seckey_without_min = LocalAuthPolicy {
        password_only: ProfileConfig::enabled_with_acr("urn:pwd"),
        password_plus_security_key: ProfileConfig::enabled_with_acr("urn:seckey"),
        minimum_profile: None,
        ..LocalAuthPolicy::default()
    };
    assert!(is_policy_relaxation(
        &pwd_and_seckey_with_totp_min,
        &pwd_and_seckey_without_min
    ));

    // Cross-mode MFA preservation when clearing `minimum_profile`:
    // {PasskeyUv, min=PasswordPlusTotp, mfa=true} -> {PasskeyUv, min=None, mfa=false}
    // drops the MFA guarantee and MUST return true.
    let old_passkey_mfa_with_totp_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        passkey: PasskeyPolicy {
            multifactor_eligible: true,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    let new_passkey_single_no_min = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        minimum_profile: None,
        passkey: PasskeyPolicy {
            multifactor_eligible: false,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    assert_eq!(old_passkey_mfa_with_totp_min.validate(&supported), Ok(()));
    assert_eq!(new_passkey_single_no_min.validate(&supported), Ok(()));
    assert!(is_policy_relaxation(
        &old_passkey_mfa_with_totp_min,
        &new_passkey_single_no_min
    ));
}

#[test]
fn phishing_resistant_replacement_preserves_retained_profiles_and_guards_expansion() {
    let supported = vec![
        "urn:seckey".to_string(),
        "urn:passkey".to_string(),
        "urn:hw".to_string(),
    ];
    for require_pr in [false, true] {
        for passkey_mfa in [false, true] {
            let make_policy = |mask: u8| {
                let config = |bit, acr| {
                    if mask & bit != 0 {
                        ProfileConfig::enabled_with_acr(acr)
                    } else {
                        ProfileConfig::disabled()
                    }
                };
                let mut policy = LocalAuthPolicy {
                    password_only: ProfileConfig::disabled(),
                    password_plus_security_key: config(1, "urn:seckey"),
                    passkey_uv: config(2, "urn:passkey"),
                    attested_hardware_key: config(4, "urn:hw"),
                    require_phishing_resistant: require_pr,
                    passkey: PasskeyPolicy {
                        multifactor_eligible: passkey_mfa,
                        disallow_backup_eligible: false,
                    },
                    ..LocalAuthPolicy::default()
                };
                policy.hardware.allowed_aaguids.insert([1; 16]);
                policy
            };
            // Masks: security key=1, passkey=2, hardware key=4.
            // Explicit policy transitions separate replacement from expansion.
            for (old_mask, new_mask, expected) in [
                (3, 5, false), // Keep security key, replace passkey with hardware.
                (3, 6, false), // Keep passkey, replace security key with hardware.
                (3, 7, true),  // Add hardware without retiring any accepted method.
                (2, 3, true),  // Add an incomparable security-key method.
                (2, 4, false), // Replace passkey with hardware.
                (5, 3, true),  // Replace hardware with a weaker passkey.
                (7, 5, false), // Remove passkey while retaining the other methods.
                (1, 5, true),  // Add hardware while retaining security key.
            ] {
                let old = make_policy(old_mask);
                let new = make_policy(new_mask);
                assert_eq!(old.validate(&supported), Ok(()));
                assert_eq!(new.validate(&supported), Ok(()));
                assert_eq!(
                    is_policy_relaxation(&old, &new),
                    expected,
                    "old={old_mask} new={new_mask} require_pr={require_pr} mfa={passkey_mfa}"
                );
            }
        }
    }
}

fn assert_passkey_mfa_eligibility_downgrade_relaxes_effective_totp_minimum(keep_totp: bool) {
    let old = LocalAuthPolicy {
        password_only: ProfileConfig::disabled(),
        password_plus_totp: ProfileConfig::enabled_with_acr("urn:totp"),
        passkey_uv: ProfileConfig::enabled_with_acr("urn:passkey"),
        passkey: PasskeyPolicy {
            multifactor_eligible: true,
            disallow_backup_eligible: false,
        },
        ..LocalAuthPolicy::default()
    };
    let supported = ["urn:totp".to_string(), "urn:passkey".to_string()];
    let mut new = old.clone();
    new.passkey.multifactor_eligible = false;
    if !keep_totp {
        new.password_plus_totp = ProfileConfig::disabled();
    }
    assert_eq!(old.minimum_profile, None);
    assert_eq!(new.minimum_profile, None);
    assert_eq!(old.validate(&supported), Ok(()));
    assert_eq!(new.validate(&supported), Ok(()));
    assert!(is_policy_relaxation(&old, &new));

    // Removing the passkey instead preserves the effective TOTP floor.
    let mut tightening = old.clone();
    tightening.passkey_uv = ProfileConfig::disabled();
    tightening.passkey.multifactor_eligible = false;
    assert!(!is_policy_relaxation(&old, &tightening));

    // An already accepted password means there was no effective TOTP floor.
    let mut with_password = old.clone();
    with_password.password_only = ProfileConfig::enabled_with_acr("urn:pwd");
    let mut with_password_after = with_password.clone();
    with_password_after.passkey.multifactor_eligible = false;
    assert!(!is_policy_relaxation(&with_password, &with_password_after));
}

#[test]
fn passkey_mfa_eligibility_downgrade_with_totp_retained_is_relaxation() {
    assert_passkey_mfa_eligibility_downgrade_relaxes_effective_totp_minimum(true);
}

#[test]
fn passkey_mfa_eligibility_downgrade_with_totp_removed_is_relaxation() {
    assert_passkey_mfa_eligibility_downgrade_relaxes_effective_totp_minimum(false);
}

#[test]
fn minimal_accepted_profiles_match_the_independent_five_profile_oracle() {
    let pwd = LocalAuthProfile::PasswordOnly.bit();
    let totp = LocalAuthProfile::PasswordPlusTotp.bit();
    let seckey = LocalAuthProfile::PasswordPlusSecurityKey.bit();
    let passkey = LocalAuthProfile::PasskeyUv.bit();
    let hardware = LocalAuthProfile::AttestedHardwareKey.bit();
    for accepted in 0u8..32 {
        for mfa in [false, true] {
            let mut expected = accepted & pwd;
            if accepted & pwd == 0 {
                expected |= accepted & totp;
                if accepted & totp == 0 {
                    expected |= accepted & seckey;
                }
                if !mfa || accepted & totp == 0 {
                    expected |= accepted & passkey;
                }
                if accepted & !hardware == 0 {
                    expected |= accepted & hardware;
                }
            }
            let minimal = minimal_accepted_mask(accepted, mfa);
            assert_eq!(minimal, expected);
            assert_eq!(minimal == 0, accepted == 0);
            for profile in LocalAuthProfile::ALL {
                if accepted & profile.bit() != 0 {
                    assert!(LocalAuthProfile::ALL.iter().any(|old_min| {
                        minimal & old_min.bit() != 0 && profile.dominates(*old_min, mfa)
                    }));
                }
            }
        }
    }
}

#[test]
fn mfa_eligibility_removal_preserves_common_guarantees_of_all_valid_accepted_sets() {
    for mask in 1u8..32 {
        for minimum in [None, Some(LocalAuthProfile::PasskeyUv)] {
            let (mut old, supported) = all_five_policy(true);
            old.password_only.enabled = mask & LocalAuthProfile::PasswordOnly.bit() != 0;
            old.password_plus_totp.enabled = mask & LocalAuthProfile::PasswordPlusTotp.bit() != 0;
            old.password_plus_security_key.enabled =
                mask & LocalAuthProfile::PasswordPlusSecurityKey.bit() != 0;
            old.passkey_uv.enabled = mask & LocalAuthProfile::PasskeyUv.bit() != 0;
            old.attested_hardware_key.enabled =
                mask & LocalAuthProfile::AttestedHardwareKey.bit() != 0;
            old.hardware.allowed_aaguids.insert([1; 16]);
            old.minimum_profile = minimum;
            if old.validate(&supported).is_err() {
                continue;
            }
            let mut new = old.clone();
            new.passkey.multifactor_eligible = false;
            assert_eq!(new.validate(&supported), Ok(()));
            let expected =
                old.passkey_uv.enabled && (minimum.is_some() || !old.password_only.enabled);
            assert_eq!(is_policy_relaxation(&old, &new), expected);
        }
    }
}
