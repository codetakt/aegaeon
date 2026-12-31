use aegaeon_pure::local_auth::{
    counter::{evaluate_counter_transition, validate_registration_counter, CounterTransition},
    flags::check_flags,
    totp::eligible_totp_steps,
    LocalAuthError,
};

#[kani::proof]
fn verify_sign_count_exact_u32_domain() {
    let stored: u32 = kani::any();
    let observed: u32 = kani::any();

    let reg = validate_registration_counter(stored);
    if stored == u32::MAX {
        assert_eq!(reg, Err(LocalAuthError::CounterExhausted));
    } else {
        assert_eq!(reg, Ok(stored));
    }

    let step = evaluate_counter_transition(stored, observed);
    if stored == u32::MAX || observed == u32::MAX {
        assert_eq!(step, Err(LocalAuthError::CounterExhausted));
    } else if stored == 0 && observed == 0 {
        assert_eq!(step, Ok(CounterTransition::UnchangedZero));
    } else if observed > stored {
        assert_eq!(step, Ok(CounterTransition::Advanced(observed)));
    } else {
        assert_eq!(step, Err(LocalAuthError::CounterDidNotAdvance));
    }
}

#[kani::proof]
fn authenticator_flags_exact_domain() {
    let raw: u8 = kani::any();
    let require_uv: bool = kani::any();
    let prior: Option<bool> = kani::any();
    let up = raw & 1 != 0;
    let uv = raw & 4 != 0;
    let eligible = raw & 8 != 0;
    let backed_up = raw & 16 != 0;
    let expected = up
        && (!require_uv || uv)
        && (!backed_up || eligible)
        && prior.is_none_or(|p| p == eligible);
    let result = check_flags(raw, require_uv, prior);
    assert_eq!(result.is_ok(), expected);
    if let Ok(state) = result {
        assert_eq!(state.eligible, eligible);
        assert_eq!(state.backed_up, backed_up);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn totp_window_exact_domain() {
    let now: i64 = kani::any();
    let prior: Option<i64> = kani::any();
    let result = eligible_totp_steps(now, prior);
    if now < 0 || prior.is_some_and(|p| p < 0) {
        assert_eq!(result, Err(LocalAuthError::InvalidTime));
        return;
    }
    let slots = result.unwrap();
    let current = i128::from(now) / 30;
    for (index, slot) in slots.into_iter().enumerate() {
        let candidate = current + index as i128 - 1;
        let eligible = candidate >= 0 && prior.is_none_or(|p| candidate > i128::from(p));
        assert_eq!(slot.is_some(), eligible);
        if let Some(step) = slot {
            assert_eq!(i128::from(step), candidate);
        }
    }
}

#[kani::proof]
fn challenge_lifetime_and_consumption() {
    use aegaeon_pure::local_auth::challenge::{
        challenge_deadline, Binding, Challenge, ClaimError, Purpose, Transaction,
    };
    use std::num::NonZeroU128;

    let issued: i64 = kani::any();
    let ttl: i64 = kani::any();
    let until = i128::from(issued) + i128::from(ttl);
    let admissible = issued >= 0 && (120..=300).contains(&ttl) && until <= i128::from(i64::MAX);
    let deadline = challenge_deadline(issued, ttl);
    assert_eq!(deadline.is_some(), admissible);
    if let Some(expiry) = deadline {
        assert_eq!(i128::from(expiry), until);
    }

    // Include corrupt/legacy persisted windows, independently of issuance.
    let expiry: i64 = kani::any();
    let now: i64 = kani::any();
    let used: bool = kani::any();
    let same_environment: bool = kani::any();
    let same_browser: bool = kani::any();
    let one = NonZeroU128::MIN;
    let other = NonZeroU128::MAX;
    let owner = Transaction {
        environment: one,
        browser: one,
    };
    let requester = Transaction {
        environment: if same_environment { one } else { other },
        browser: if same_browser { one } else { other },
    };
    let mut challenge = Challenge {
        transaction: owner,
        binding: Binding {
            rp_id: "example.org",
            origin: "https://example.org",
            purpose: Purpose::DiscoverableSignIn,
        },
        bytes: [0; 32],
        issued_at: issued,
        expires_at: expiry,
        consumed: used,
    };
    let attempt = challenge.claim(requester, now);
    let bound = same_environment && same_browser;
    assert_eq!(challenge.consumed, used || bound);
    let duration = i128::from(expiry) - i128::from(issued);
    let live = issued >= 0 && (120..=300).contains(&duration) && issued <= now && now < expiry;
    assert_eq!(attempt.is_ok(), bound && !used && live);
    if bound || used {
        let retry_time: i64 = kani::any();
        assert!(matches!(
            challenge.claim(owner, retry_time),
            Err(ClaimError::AlreadyConsumed)
        ));
    }
}

use aegaeon_pure::local_auth::{attestation, auth_data, cose};

#[kani::proof]
fn cose_wire() {
    let raw: [u8; cose::MAX_BYTES] = kani::any();
    let n = usize::from(kani::any::<u8>());
    if let Some(input) = raw.get(..n) {
        if let Some(key) = cose::parse(input) {
            let expected = match key.algorithm() {
                cose::Algorithm::Es256 => (77, 65),
                cose::Algorithm::Es384 => (110, 97),
                cose::Algorithm::Ed25519 => (42, 32),
            };
            assert_eq!(key.raw().len(), expected.0);
            assert_eq!(key.verification_key().len(), expected.1);
        }
    }
}

#[kani::proof]
fn authenticator_wire() {
    let raw: [u8; 167] = kani::any();
    let n = usize::from(kani::any::<u8>());
    let ceremony = if kani::any() {
        auth_data::Ceremony::Create
    } else {
        auth_data::Ceremony::Get {
            eligible: kani::any(),
            stored: kani::any(),
        }
    };
    if let Some(input) = raw.get(..n) {
        if let Ok(data) = auth_data::parse(input, &[0; 32], kani::any(), ceremony) {
            assert!(n >= 37);
            assert_eq!(
                data.credential.is_some(),
                matches!(ceremony, auth_data::Ceremony::Create)
            );
            assert_ne!(data.counter, u32::MAX);
        }
    }

    let mut assertion = [0u8; 51];
    assertion[32] = 0x85;
    assertion[37..].copy_from_slice(b"\xa1\x6bcredProtect\x01");
    let value = kani::any::<u8>();
    assertion[50] = value;
    let get = auth_data::Ceremony::Get {
        eligible: false,
        stored: 0,
    };
    let accepted = auth_data::parse(&assertion, &[0; 32], true, get).is_ok();
    assert_eq!(accepted, (1..=3).contains(&value));
    assertion[39] = b'x';
    let unknown = auth_data::parse(&assertion, &[0; 32], true, get);
    assert!(unknown.is_err());
}

#[kani::proof]
fn attestation_wire() {
    // Vary every byte position of a complete envelope, including lengths,
    // chain, algorithm and the embedded credential. Also check all truncations.
    let mut raw = *b"\xa3hauthDataXb\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00A\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01X\xa4\x01\x01\x03\x27 \x06!X \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00cfmtfpackedgattStmt\xa3cx5c\x81AXcsigAXcalg\x27";
    let i = usize::from(kani::any::<u8>());
    if let Some(byte) = raw.get_mut(i) {
        *byte = kani::any();
    }
    let n = usize::from(kani::any::<u8>());
    if let Some(input) = raw.get(..n) {
        if let Some(object) = attestation::parse(input, &[0; 32], kani::any()) {
            assert!(object.data.credential.is_some());
            if let attestation::Statement::Full { chain, .. } = object.statement {
                let certs = chain.certificates();
                assert!(!certs.is_empty() && certs.len() <= attestation::MAX_CERTS);
            }
        }
    }
}

use aegaeon_pure::local_auth::{
    challenge::{Binding, Purpose},
    client_data,
};

#[kani::proof]
fn challenge_encoding() {
    let input: [u8; 43] = kani::any();
    if client_data::decode_challenge(&input).is_some() {
        assert_ne!(input[42], b'=');
    }
}

#[kani::proof]
fn client_wire() {
    let raw = br#"{"type":"webauthn.get","origin":"https://a.test","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","crossOrigin":false,"x":[{"\u006b":-1.0e2},true,false,null,"\uD800\uDC00"]}"#;
    let expected: [u8; 32] = kani::any();
    let binding = Binding {
        rp_id: "a.test",
        origin: "https://a.test",
        purpose: Purpose::DiscoverableSignIn,
    };
    let parsed = client_data::parse(raw).and_then(|d| d.verify(binding, &expected));
    assert_eq!(parsed.is_some(), expected == [0; 32]);
    if let Some(data) = parsed {
        assert_eq!(data.raw().len(), raw.len());
        assert_eq!(expected, [0; 32]);
    }
}

#[kani::proof]
fn metadata_policy() {
    use aegaeon_pure::local_auth::mds::{self, Models, Status};
    let date = mds::midnight("2024-03-01").unwrap();
    assert_eq!(date, 1709251200);
    let serial: u64 = kani::any();
    let prev: u64 = kani::any();
    let now: i64 = kani::any();
    assert_eq!(
        mds::current(serial, prev, date, now),
        serial > prev && now <= 1709251199
    );
    assert!(mds::current(1, 0, date, date - 1));
    assert!(!mds::current(1, 0, date, date));
    assert!(!mds::current(1, 0, date, date + 1));
    let id: [u8; 16] = kani::any();
    assert!(!Models {
        allow: &[id],
        deny: &[id]
    }
    .allows(&id));
    assert!(!Models {
        allow: &[],
        deny: &[]
    }
    .allows(&id));
    let effective: i64 = kani::any();
    for status in [
        Status::Revoked,
        Status::VerificationBypass,
        Status::AttestationCompromise,
        Status::RemoteCompromise,
        Status::PhysicalCompromise,
    ] {
        assert_eq!(status.blocks(effective, now), effective <= now);
    }
    let bits: u8 = kani::any();
    let allowed = mds::hardware_allowed(
        bits & 1 != 0,
        bits & 2 != 0,
        bits & 4 != 0,
        bits & 8 != 0,
        bits & 16 != 0,
        bits & 32 != 0,
        bits & 64 != 0,
    );
    assert_eq!(allowed, bits & 127 == 119);
}

#[kani::proof]
fn client_utf8_span() {
    let first: u8 = kani::any();
    assert_eq!(client_data::valid_utf8_span(&[first]), first.is_ascii());
    let rest: u8 = kani::any();
    let valid = first.is_ascii() && rest.is_ascii()
        || (0xc2..=0xdf).contains(&first) && (0x80..=0xbf).contains(&rest);
    assert_eq!(client_data::valid_utf8_span(&[first, rest]), valid);
}

#[kani::proof]
fn attestation_profiles() {
    // Exercise every subtype and the maximum certificate count without
    // attributing cryptographic validity to these opaque byte strings.
    let none = b"\xa3cfmtdnonehauthDataXb\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00A\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01X\xa4\x01\x01\x03\x27 \x06!X \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00gattStmt\xa0";
    let own = b"\xa3hauthDataXb\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00A\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01X\xa4\x01\x01\x03\x27 \x06!X \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00gattStmt\xa2csigAXcalg\x27cfmtfpacked";
    let full = b"\xa3cfmtfpackedgattStmt\xa3calg&csigAXcx5c\x86AXAXAXAXAXAXhauthDataXb\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00A\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01X\xa4\x01\x01\x03\x27 \x06!X \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    use attestation::Statement;
    let plain = attestation::parse(none, &[0; 32], false).unwrap();
    assert!(matches!(plain.statement, Statement::None));
    let own = attestation::parse(own, &[0; 32], false).unwrap();
    assert!(matches!(own.statement, Statement::SelfSigned { .. }));
    let full = attestation::parse(full, &[0; 32], false).unwrap();
    assert!(matches!(full.statement, Statement::Full { .. }));
}

#[kani::proof]
fn client_wire_mutations() {
    // A syntactic fragment with object and array nesting and a surrogate pair.
    // The unchanged fragment has exactly one complete prefix.
    let mut raw = *br#"{"\uD800\uDC00":[1,{}]}"#;
    let i = usize::from(kani::any::<u8>());
    if let Some(b) = raw.get_mut(i) {
        *b = kani::any();
    }
    let n = usize::from(kani::any::<u8>());
    if let Some(input) = raw.get(..n) {
        let complete = client_data::parse(input).unwrap().check_structure();
        if i >= raw.len() {
            assert_eq!(complete, n == raw.len());
        }
    }
}

#[kani::proof]
fn totp_six_digits() {
    use aegaeon_pure::local_auth::totp::{code_matches, truncate_six};

    let short: [u8; 20] = kani::any();
    let long: [u8; 32] = kani::any();
    let digest: &[u8] = if kani::any() { &short } else { &long };
    let code = truncate_six(digest).unwrap();
    assert!(code <= 999_999);

    let expected: u32 = kani::any();
    let digits: [u8; 6] = kani::any();
    let mut value = 0u32;
    let mut valid = true;
    for digit in digits {
        valid &= digit.is_ascii_digit();
        value = value * 10 + u32::from(digit.wrapping_sub(b'0'));
    }
    let matches = code_matches(expected, &digits);
    assert_eq!(matches, valid && value == expected);
}

#[kani::proof]
fn policy_lattice_and_amr() {
    use aegaeon_pure::local_auth::policy::{
        derive_local_amr, AmrValue, AttestedHardwarePairing, LocalAuthEvidence, LocalAuthProfile,
        PasskeyEvidence, PasskeyPolicy,
    };

    fn pick_profile() -> LocalAuthProfile {
        let i: u8 = kani::any();
        kani::assume(i < 5);
        LocalAuthProfile::ALL[usize::from(i)]
    }

    let a = pick_profile();
    let b = pick_profile();
    let c = pick_profile();
    let passkey_mfa: bool = kani::any();
    let require_pr: bool = kani::any();

    assert!(a.dominates(a, passkey_mfa));
    if a.dominates(b, passkey_mfa) && b.dominates(a, passkey_mfa) {
        assert_eq!(a, b);
    }
    if a.dominates(b, passkey_mfa) && b.dominates(c, passkey_mfa) {
        assert!(a.dominates(c, passkey_mfa));
    }
    if a.dominates(b, passkey_mfa) {
        if b.is_phishing_resistant() {
            assert!(a.is_phishing_resistant());
        }
        if b.emits_mfa(passkey_mfa) {
            assert!(a.emits_mfa(passkey_mfa));
        }
    }
    let passkey_dom_totp =
        LocalAuthProfile::PasskeyUv.dominates(LocalAuthProfile::PasswordPlusTotp, passkey_mfa);
    assert_eq!(passkey_dom_totp, passkey_mfa);
    let seckey_dom_passkey = LocalAuthProfile::PasswordPlusSecurityKey
        .dominates(LocalAuthProfile::PasskeyUv, passkey_mfa);
    assert!(!seckey_dom_passkey);
    let passkey_dom_seckey = LocalAuthProfile::PasskeyUv
        .dominates(LocalAuthProfile::PasswordPlusSecurityKey, passkey_mfa);
    assert!(!passkey_dom_seckey);
    if require_pr {
        let totp_pr =
            LocalAuthProfile::PasswordPlusTotp.satisfies_requirement(b, true, passkey_mfa);
        let pwd_pr = LocalAuthProfile::PasswordOnly.satisfies_requirement(b, true, passkey_mfa);
        assert!(!totp_pr);
        assert!(!pwd_pr);
    }
    let req_sat = a.satisfies_requirement(b, require_pr, passkey_mfa);
    let req_expected = a.dominates(b, passkey_mfa) && (!require_pr || a.is_phishing_resistant());
    assert_eq!(req_sat, req_expected);

    let pk_policy = PasskeyPolicy {
        multifactor_eligible: passkey_mfa,
        disallow_backup_eligible: kani::any(),
    };
    let ev = PasskeyEvidence {
        registration_up: kani::any(),
        registration_uv: kani::any(),
        assertion_up: kani::any(),
        assertion_uv: kani::any(),
        backup_eligible: kani::any(),
    };
    let pk_res = derive_local_amr(LocalAuthEvidence::PasskeyUv(ev), pk_policy);
    let pk_ok = ev.registration_up
        && ev.registration_uv
        && ev.assertion_up
        && ev.assertion_uv
        && (!pk_policy.disallow_backup_eligible || !ev.backup_eligible);
    assert_eq!(pk_res.is_ok(), pk_ok);
    if let Ok(amr) = pk_res {
        assert!(!amr.contains(AmrValue::Hwk));
        assert!(amr.contains(AmrValue::User));
        assert_eq!(amr.contains(AmrValue::Mfa), pk_policy.multifactor_eligible);
    }

    let sec_up: bool = kani::any();
    let sec_res = derive_local_amr(
        LocalAuthEvidence::PasswordPlusSecurityKey {
            assertion_up: sec_up,
        },
        pk_policy,
    );
    assert_eq!(sec_res.is_ok(), sec_up);
    if let Ok(amr) = sec_res {
        assert!(!amr.contains(AmrValue::Hwk));
        assert!(amr.contains(AmrValue::Pwd));
        assert!(amr.contains(AmrValue::User));
        assert!(amr.contains(AmrValue::Mfa));
    }

    let proven: bool = kani::any();
    let be: bool = kani::any();
    let with_pwd: bool = kani::any();
    let pairing = if with_pwd {
        AttestedHardwarePairing::WithPassword
    } else {
        AttestedHardwarePairing::PasswordlessUv {
            registration_up: ev.registration_up,
            registration_uv: ev.registration_uv,
            assertion_up: ev.assertion_up,
            assertion_uv: ev.assertion_uv,
        }
    };
    let hw_res = derive_local_amr(
        LocalAuthEvidence::AttestedHardwareKey {
            proven_hardware_attestation: proven,
            backup_eligible: be,
            pairing,
        },
        pk_policy,
    );
    let pairing_ok = with_pwd
        || (ev.registration_up && ev.registration_uv && ev.assertion_up && ev.assertion_uv);
    assert_eq!(hw_res.is_ok(), proven && !be && pairing_ok);
    if let Ok(amr) = hw_res {
        assert!(amr.contains(AmrValue::Hwk));
        assert!(amr.contains(AmrValue::Mfa));
    }

    // Verify allocation-free active-policy session satisfaction (used by
    // evaluate_achieved_acr / local_session_satisfies when requested_acr is None).
    use aegaeon_pure::local_auth::policy::{
        effective_accepted_mask, profile_satisfies_active_policy,
    };
    let mask: u8 = kani::any();
    kani::assume(mask < 32);
    let has_min: bool = kani::any();
    let opt_min = if has_min { Some(b) } else { None };
    let sat = profile_satisfies_active_policy(a, mask, opt_min, require_pr, passkey_mfa);
    let expected = (mask & a.bit()) != 0
        && (!require_pr || a.is_phishing_resistant())
        && (!has_min || a.dominates(b, passkey_mfa));
    assert_eq!(sat, expected);
    let in_mask = (effective_accepted_mask(mask, opt_min, require_pr, passkey_mfa) & a.bit()) != 0;
    assert_eq!(in_mask, expected);
}

#[kani::proof]
fn policy_relaxation_soundness() {
    use aegaeon_pure::local_auth::policy::{
        effective_accepted_mask, has_injective_enabled_acr_slots,
        is_phishing_resistant_active_mask, is_scalar_policy_relaxation, minimal_accepted_mask,
        LocalAuthProfile, PolicyRelaxationSnapshot,
    };

    fn any_min() -> Option<LocalAuthProfile> {
        let tag: u8 = kani::any();
        kani::assume(tag <= 5);
        if tag == 5 {
            None
        } else {
            Some(LocalAuthProfile::ALL[usize::from(tag)])
        }
    }

    fn any_slot() -> Option<u8> {
        let tag: u8 = kani::any();
        kani::assume(tag <= 10);
        if tag == 10 {
            None
        } else {
            Some(tag)
        }
    }

    fn any_snapshot() -> PolicyRelaxationSnapshot {
        let mask: u8 = kani::any();
        kani::assume(mask < 32);
        let skew: u8 = kani::any();
        kani::assume(skew <= 2);
        PolicyRelaxationSnapshot {
            enabled_mask: mask,
            acr_slots: [any_slot(), any_slot(), any_slot(), any_slot(), any_slot()],
            minimum_profile: any_min(),
            require_phishing_resistant: kani::any(),
            totp_allow_sha1: kani::any(),
            totp_skew_steps: skew,
            passkey_multifactor_eligible: kani::any(),
            passkey_disallow_backup_eligible: kani::any(),
            hardware_disallow_backup_eligible: kani::any(),
            max_failed_attempts: kani::any(),
            lockout_duration_secs: kani::any(),
            recovery_permit_ttl_secs: kani::any(),
            recovery_session_ttl_secs: kani::any(),
        }
    }

    let old = any_snapshot();
    assert!(!is_scalar_policy_relaxation(old, old));

    let new = any_snapshot();
    let relaxed = is_scalar_policy_relaxation(old, new);
    if (old.require_phishing_resistant && !new.require_phishing_resistant)
        || (!old.totp_allow_sha1 && new.totp_allow_sha1)
        || new.totp_skew_steps > old.totp_skew_steps
        || (old.hardware_disallow_backup_eligible && !new.hardware_disallow_backup_eligible)
        || new.max_failed_attempts > old.max_failed_attempts
        || new.lockout_duration_secs < old.lockout_duration_secs
        || new.recovery_permit_ttl_secs > old.recovery_permit_ttl_secs
        || new.recovery_session_ttl_secs > old.recovery_session_ttl_secs
    {
        assert!(relaxed);
    }
    // Fail-closed on duplicate enabled ACR slots in any changed target policy.
    if old != new && !has_injective_enabled_acr_slots(new.enabled_mask, new.acr_slots) {
        assert!(relaxed);
    }

    let old_acc = effective_accepted_mask(
        old.enabled_mask,
        old.minimum_profile,
        old.require_phishing_resistant,
        old.passkey_multifactor_eligible,
    );
    let new_acc = effective_accepted_mask(
        new.enabled_mask,
        new.minimum_profile,
        new.require_phishing_resistant,
        new.passkey_multifactor_eligible,
    );

    if let Some(old_min) = old.minimum_profile {
        if old_acc == 0 || new_acc == 0 {
            match new.minimum_profile {
                None => assert!(relaxed),
                Some(new_min) => {
                    if !new_min.dominates(old_min, old.passkey_multifactor_eligible)
                        || !new_min.dominates(old_min, new.passkey_multifactor_eligible)
                    {
                        assert!(relaxed);
                    }
                }
            }
        } else {
            // Effective-accepted cross-mode check: if any profile `witness`
            // actually accepted in `new` fails to satisfy `old_min` in either
            // `old`'s or `new`'s mode, `old`'s minimum assurance was lowered.
            let w_idx: u8 = kani::any();
            kani::assume(w_idx < 5);
            let witness = LocalAuthProfile::ALL[usize::from(w_idx)];
            if (new_acc & witness.bit()) != 0
                && (!witness.dominates(old_min, old.passkey_multifactor_eligible)
                    || !witness.dominates(old_min, new.passkey_multifactor_eligible))
            {
                assert!(relaxed);
            }
        }
    }
    if old_acc != 0
        && is_phishing_resistant_active_mask(old_acc, old.require_phishing_resistant)
        && !is_phishing_resistant_active_mask(new_acc, new.require_phishing_resistant)
    {
        assert!(relaxed);
    }

    // An independent closed-form oracle for the five-profile minimal set.
    let pwd = LocalAuthProfile::PasswordOnly.bit();
    let totp = LocalAuthProfile::PasswordPlusTotp.bit();
    let seckey = LocalAuthProfile::PasswordPlusSecurityKey.bit();
    let passkey = LocalAuthProfile::PasskeyUv.bit();
    let hardware = LocalAuthProfile::AttestedHardwareKey.bit();
    let mut expected_minimal = old_acc & pwd;
    if old_acc & pwd == 0 {
        expected_minimal |= old_acc & totp;
        if old_acc & totp == 0 {
            expected_minimal |= old_acc & seckey;
        }
        if !old.passkey_multifactor_eligible || old_acc & totp == 0 {
            expected_minimal |= old_acc & passkey;
        }
        if old_acc & !hardware == 0 {
            expected_minimal |= old_acc & hardware;
        }
    }
    let old_minimal = minimal_accepted_mask(old_acc, old.passkey_multifactor_eligible);
    assert_eq!(old_minimal, expected_minimal);
    assert_eq!(old_minimal == 0, old_acc == 0);

    // Converse completeness 1: every newly accepted profile must dominate some
    // old minimal accepted profile in BOTH modes. The old minimal set is fixed
    // in the old mode, so a passkey cannot hide loss of the TOTP floor by self-match.
    let cand_idx: u8 = kani::any();
    kani::assume(cand_idx < 5);
    let candidate = LocalAuthProfile::ALL[usize::from(cand_idx)];

    // Check the common MFA guarantee independently through each profile's
    // evidence-derived capability, not the implementation's bit-mask formula.
    let mut old_all_mfa = old_acc != 0;
    for profile in LocalAuthProfile::ALL {
        if old_acc & profile.bit() != 0 && !profile.emits_mfa(old.passkey_multifactor_eligible) {
            old_all_mfa = false;
        }
    }
    if old_all_mfa
        && (new_acc & candidate.bit()) != 0
        && !candidate.emits_mfa(new.passkey_multifactor_eligible)
    {
        assert!(relaxed);
    }

    if old_acc != 0 && (new_acc & candidate.bit()) != 0 {
        let mut dominates_any_old = false;
        let mut j = 0usize;
        while j < 5 {
            let prev = LocalAuthProfile::ALL[j];
            if (old_minimal & prev.bit()) != 0
                && candidate.dominates(prev, old.passkey_multifactor_eligible)
                && candidate.dominates(prev, new.passkey_multifactor_eligible)
            {
                dominates_any_old = true;
            }
            j += 1;
        }
        if !dominates_any_old {
            assert!(relaxed);
        }
    }

    // Under an active phishing-resistant policy, a pure accepted-set expansion
    // is a relaxation. A replacement is tightening only when every added
    // profile strictly dominates every removed profile across both modes.
    let added = new_acc & !old_acc;
    let removed = old_acc & !new_acc;
    if old_acc != 0
        && is_phishing_resistant_active_mask(old_acc, old.require_phishing_resistant)
        && added != 0
    {
        if removed == 0 {
            assert!(relaxed);
        } else if (added & candidate.bit()) != 0 {
            let prev_idx: u8 = kani::any();
            kani::assume(prev_idx < 5);
            let prev = LocalAuthProfile::ALL[usize::from(prev_idx)];
            if (removed & prev.bit()) != 0
                && (!candidate.strictly_dominates(prev, old.passkey_multifactor_eligible)
                    || !candidate.strictly_dominates(prev, new.passkey_multifactor_eligible))
            {
                assert!(relaxed);
            }
        }
    }

    // Converse completeness 3: renaming/clearing an enabled profile's existing
    // ACR slot while it remains enabled, or reassigning/swapping an enabled
    // profile's ACR slot onto ANY different enabled profile (weaker,
    // incomparable, or stronger), always flags relaxation.
    let old_idx: u8 = kani::any();
    kani::assume(old_idx < 5);
    let p_old = LocalAuthProfile::ALL[usize::from(old_idx)];
    let p_new = candidate;
    if old != new
        && (old.enabled_mask & p_old.bit()) != 0
        && (new.enabled_mask & p_old.bit()) != 0
        && old.acr_slots[usize::from(old_idx)].is_some()
        && new.acr_slots[usize::from(old_idx)] != old.acr_slots[usize::from(old_idx)]
    {
        assert!(relaxed);
    }
    if old != new
        && (old.enabled_mask & p_old.bit()) != 0
        && (new.enabled_mask & p_new.bit()) != 0
        && p_old != p_new
    {
        if let (Some(s_old), Some(s_new)) = (
            old.acr_slots[usize::from(old_idx)],
            new.acr_slots[usize::from(cand_idx)],
        ) {
            if s_old == s_new {
                assert!(relaxed);
            }
        }
    }

    // Initial non-SHA1 enablement from legacy password-only default with distinct
    // ACR slots is never a relaxation.
    let legacy = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordOnly.bit(),
        acr_slots: [Some(0), None, None, None, None],
        minimum_profile: None,
        require_phishing_resistant: false,
        totp_allow_sha1: false,
        totp_skew_steps: 1,
        passkey_multifactor_eligible: false,
        passkey_disallow_backup_eligible: false,
        hardware_disallow_backup_eligible: true,
        max_failed_attempts: 5,
        lockout_duration_secs: 900,
        recovery_permit_ttl_secs: 600,
        recovery_session_ttl_secs: 86_400,
    };
    let extra_mask: u8 = kani::any();
    kani::assume(extra_mask < 32 && extra_mask != 0);
    let initial = PolicyRelaxationSnapshot {
        enabled_mask: extra_mask,
        acr_slots: [Some(0), Some(1), Some(2), Some(3), Some(4)],
        ..legacy
    };
    assert!(!is_scalar_policy_relaxation(legacy, initial));

    // MFA eligibility removal loses the implicit TOTP minimum even when the
    // passkey was already accepted, with TOTP either retained or removed.
    let implicit_totp_floor = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordPlusTotp.bit() | LocalAuthProfile::PasskeyUv.bit(),
        acr_slots: [None, Some(1), None, Some(3), None],
        passkey_multifactor_eligible: true,
        ..legacy
    };
    let keep_totp: bool = kani::any();
    let single_factor_passkey = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasskeyUv.bit()
            | if keep_totp {
                LocalAuthProfile::PasswordPlusTotp.bit()
            } else {
                0
            },
        passkey_multifactor_eligible: false,
        ..implicit_totp_floor
    };
    assert!(is_scalar_policy_relaxation(
        implicit_totp_floor,
        single_factor_passkey
    ));

    // Strict tightening that removes a redundant minimum_profile while disabling
    // weaker profiles (preserving the remaining profile's ACR slot) is never a
    // relaxation.
    let with_min = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordPlusTotp.bit()
            | LocalAuthProfile::PasswordPlusSecurityKey.bit(),
        acr_slots: [None, Some(1), Some(2), None, None],
        minimum_profile: Some(LocalAuthProfile::PasswordPlusTotp),
        ..legacy
    };
    let tightened_no_min = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordPlusSecurityKey.bit(),
        acr_slots: [None, None, Some(2), None, None],
        minimum_profile: None,
        ..legacy
    };
    let tightened_relaxed = is_scalar_policy_relaxation(with_min, tightened_no_min);
    assert!(!tightened_relaxed);
    let pr_before = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordPlusSecurityKey.bit()
            | LocalAuthProfile::PasskeyUv.bit(),
        acr_slots: [None, None, Some(2), Some(3), None],
        require_phishing_resistant: true,
        ..legacy
    };
    let pr_tightened = PolicyRelaxationSnapshot {
        enabled_mask: LocalAuthProfile::PasswordPlusSecurityKey.bit()
            | LocalAuthProfile::AttestedHardwareKey.bit(),
        acr_slots: [None, None, Some(2), None, Some(4)],
        ..pr_before
    };
    assert!(!is_scalar_policy_relaxation(pr_before, pr_tightened));
    let pr_expanded = PolicyRelaxationSnapshot {
        enabled_mask: pr_before.enabled_mask | LocalAuthProfile::AttestedHardwareKey.bit(),
        acr_slots: [None, None, Some(2), Some(3), Some(4)],
        ..pr_before
    };
    assert!(is_scalar_policy_relaxation(pr_before, pr_expanded));
}

#[kani::proof]
#[kani::unwind(8)]
fn authority_profile_factor_bijection() {
    use aegaeon_pure::local_auth::authority::{
        LocalFactorKind, ScalarAuthorityPolicy, scalar_authority_satisfies_active_policy,
        scalar_factor_attributes_satisfy_policy, validate_local_authority_shape,
    };
    use aegaeon_pure::local_auth::policy::{AmrValue, LocalAuthProfile};

    let p_idx: u8 = kani::any();
    kani::assume(p_idx < 5);
    let profile = LocalAuthProfile::ALL[usize::from(p_idx)];

    let f_len: usize = kani::any();
    kani::assume(f_len <= 3);
    let f0_idx: u8 = kani::any();
    let f1_idx: u8 = kani::any();
    let f2_idx: u8 = kani::any();
    kani::assume(f0_idx < 3 && f1_idx < 3 && f2_idx < 3);
    let f_buf = [
        LocalFactorKind::ALL[usize::from(f0_idx)],
        LocalFactorKind::ALL[usize::from(f1_idx)],
        LocalFactorKind::ALL[usize::from(f2_idx)],
    ];
    let factors = &f_buf[..f_len];

    const AMRS: [AmrValue; 5] = [
        AmrValue::Pwd,
        AmrValue::Otp,
        AmrValue::User,
        AmrValue::Hwk,
        AmrValue::Mfa,
    ];
    let a_len: usize = kani::any();
    kani::assume(a_len <= 4);
    let a0: u8 = kani::any();
    let a1: u8 = kani::any();
    let a2: u8 = kani::any();
    let a3: u8 = kani::any();
    kani::assume(a0 < 5 && a1 < 5 && a2 < 5 && a3 < 5);
    let a_buf = [
        AMRS[usize::from(a0)],
        AMRS[usize::from(a1)],
        AMRS[usize::from(a2)],
        AMRS[usize::from(a3)],
    ];
    let amr = &a_buf[..a_len];

    let valid = validate_local_authority_shape(profile, factors, amr);
    let expected_canonical = matches!(
        (profile, factors, amr),
        (
            LocalAuthProfile::PasswordOnly,
            [LocalFactorKind::Password],
            [AmrValue::Pwd]
        ) | (
            LocalAuthProfile::PasswordPlusTotp,
            [LocalFactorKind::Password, LocalFactorKind::Totp],
            [AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa]
        ) | (
            LocalAuthProfile::PasswordPlusSecurityKey,
            [LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            [AmrValue::Pwd, AmrValue::User, AmrValue::Mfa]
        ) | (
            LocalAuthProfile::PasskeyUv,
            [LocalFactorKind::WebAuthn],
            [AmrValue::User]
        ) | (
            LocalAuthProfile::PasskeyUv,
            [LocalFactorKind::WebAuthn],
            [AmrValue::User, AmrValue::Mfa]
        ) | (
            LocalAuthProfile::AttestedHardwareKey,
            [LocalFactorKind::WebAuthn],
            [AmrValue::Hwk, AmrValue::User, AmrValue::Mfa]
        ) | (
            LocalAuthProfile::AttestedHardwareKey,
            [LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            [AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa]
        )
    );
    assert_eq!(valid, expected_canonical);

    let enabled_mask: u8 = kani::any();
    kani::assume(enabled_mask < 32);
    let min_choice: u8 = kani::any();
    kani::assume(min_choice <= 5);
    let min_profile = if min_choice < 5 {
        Some(LocalAuthProfile::ALL[usize::from(min_choice)])
    } else {
        None
    };
    let req_pr: bool = kani::any();
    let pk_mfa: bool = kani::any();
    let allow_sha1: bool = kani::any();
    let pk_disallow_be: bool = kani::any();

    let pol = ScalarAuthorityPolicy {
        enabled_mask,
        minimum_profile: min_profile,
        require_phishing_resistant: req_pr,
        passkey_multifactor_eligible: pk_mfa,
        totp_allow_sha1: allow_sha1,
        passkey_disallow_backup_eligible: pk_disallow_be,
    };

    let pol_ok = scalar_authority_satisfies_active_policy(pol, profile, factors, amr);
    let passkey_mfa_matches =
        profile != LocalAuthProfile::PasskeyUv || (amr.contains(&AmrValue::Mfa) == pk_mfa);
    let expected_pol_ok = valid
        && passkey_mfa_matches
        && if pol.is_legacy_password_only_mode() {
            profile == LocalAuthProfile::PasswordOnly
        } else {
            (enabled_mask & profile.bit()) != 0
                && min_profile.is_none_or(|min_p| profile.dominates(min_p, pk_mfa))
                && (!req_pr || profile.is_phishing_resistant())
        };
    assert_eq!(pol_ok, expected_pol_ok);

    let totp_sha1: Option<bool> = kani::any();
    let wa_be: Option<bool> = kani::any();
    let wa_direct: Option<bool> = kani::any();
    let attr_ok =
        scalar_factor_attributes_satisfy_policy(pol, profile, totp_sha1, wa_be, wa_direct);
    let expected_attr_ok = !matches!(totp_sha1, Some(true) if !allow_sha1)
        && !(profile == LocalAuthProfile::PasskeyUv && pk_disallow_be && wa_be == Some(true))
        && !(profile == LocalAuthProfile::AttestedHardwareKey && wa_be == Some(true))
        && !(profile == LocalAuthProfile::AttestedHardwareKey && wa_direct != Some(true));
    assert_eq!(attr_ok, expected_attr_ok);
}
