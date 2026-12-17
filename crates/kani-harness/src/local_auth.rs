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
