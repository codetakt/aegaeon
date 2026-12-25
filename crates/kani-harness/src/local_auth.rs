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
