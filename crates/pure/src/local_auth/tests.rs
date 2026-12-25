use super::counter::{
    evaluate_counter_transition, validate_registration_counter, CounterTransition,
};
use super::flags::{check_flags, BackupState};
use super::totp::eligible_totp_steps;
use super::LocalAuthError;

#[test]
fn counter_distinguishes_zero_nonincreasing_counter_and_u32_max_exhaustion() {
    assert_eq!(validate_registration_counter(0), Ok(0));
    assert_eq!(
        validate_registration_counter(u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
    assert_eq!(
        evaluate_counter_transition(0, 0),
        Ok(CounterTransition::UnchangedZero)
    );
    assert_eq!(
        evaluate_counter_transition(0, 1),
        Ok(CounterTransition::Advanced(1))
    );
    assert_eq!(
        evaluate_counter_transition(5, 5),
        Err(LocalAuthError::CounterDidNotAdvance)
    );
    assert_eq!(
        evaluate_counter_transition(5, 4),
        Err(LocalAuthError::CounterDidNotAdvance)
    );
    assert_eq!(
        evaluate_counter_transition(u32::MAX - 1, u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
    assert_eq!(
        evaluate_counter_transition(u32::MAX, u32::MAX),
        Err(LocalAuthError::CounterExhausted)
    );
}

#[test]
fn presence_verification_and_backup_state_are_independent() {
    assert_eq!(
        check_flags(0x04, true, None),
        Err(LocalAuthError::UserPresenceRequired)
    );
    assert_eq!(
        check_flags(0x01, true, None),
        Err(LocalAuthError::UserVerificationRequired)
    );
    assert_eq!(
        check_flags(0x15, true, None),
        Err(LocalAuthError::InvalidBackupState)
    );
    assert_eq!(
        check_flags(0x0d, true, Some(false)),
        Err(LocalAuthError::BackupEligibilityMutated)
    );
    assert_eq!(
        check_flags(0x1d, true, Some(true)),
        Ok(BackupState {
            eligible: true,
            backed_up: true
        })
    );
    assert_eq!(
        check_flags(0x0d, true, Some(true)),
        Ok(BackupState {
            eligible: true,
            backed_up: false
        })
    );
}

#[test]
fn totp_window_preserves_replay_floor_at_epoch_and_clock_boundaries() {
    assert_eq!(
        eligible_totp_steps(-1, None),
        Err(LocalAuthError::InvalidTime)
    );
    assert_eq!(
        eligible_totp_steps(0, Some(-1)),
        Err(LocalAuthError::InvalidTime)
    );
    assert_eq!(eligible_totp_steps(0, None), Ok([None, Some(0), Some(1)]));
    assert_eq!(eligible_totp_steps(29, Some(0)), Ok([None, None, Some(1)]));
    assert_eq!(eligible_totp_steps(30, Some(1)), Ok([None, None, Some(2)]));
    assert_eq!(eligible_totp_steps(0, Some(2)), Ok([None; 3]));
    let current = i64::MAX / 30;
    assert_eq!(
        eligible_totp_steps(i64::MAX, None),
        Ok([Some(current - 1), Some(current), Some(current + 1)])
    );
}

mod challenge {
    use super::super::challenge::{
        challenge_deadline, Binding, Challenge, ClaimError, ClientData, Purpose, Transaction,
    };
    use std::num::NonZeroU128 as Id;

    const TX: Transaction = Transaction {
        environment: Id::MIN,
        browser: Id::MAX,
    };
    const RP: Binding<'static> = Binding {
        rp_id: "id.example.org",
        origin: "https://id.example.org:8443",
        purpose: Purpose::DiscoverableSignIn,
    };
    const GET: ClientData<'static> = ClientData {
        ceremony_type: "webauthn.get",
        origin: RP.origin,
        cross_origin: false,
        top_origin: None,
        challenge: &[42; 32],
    };

    fn issue(binding: Binding<'static>) -> Challenge<'static> {
        Challenge::issue(TX, binding, [42; 32], 100, 120).unwrap()
    }

    #[test]
    fn ttl_and_restored_windows_fail_closed() {
        assert_eq!(challenge_deadline(i64::MAX - 300, 300), Some(i64::MAX));
        for (start, ttl) in [(-1, 120), (0, 119), (0, 301), (i64::MAX - 119, 120)] {
            assert!(Challenge::issue(TX, RP, [42; 32], start, ttl).is_none());
        }
        for (start, end) in [(-1, 120), (100, 219), (100, 401), (i64::MIN, i64::MAX)] {
            let mut row = issue(RP);
            row.issued_at = start;
            row.expires_at = end;
            assert_eq!(row.claim(TX, 100).err(), Some(ClaimError::InvalidWindow));
            assert!(row.consumed);
        }
        for now in [i64::MIN, 99, 220, i64::MAX] {
            let mut row = issue(RP);
            assert_eq!(row.claim(TX, now).err(), Some(ClaimError::OutsideWindow));
            assert_eq!(row.claim(TX, 100).err(), Some(ClaimError::AlreadyConsumed));
        }
        for now in [100, 219] {
            let mut row = issue(RP);
            assert!(row.claim(TX, now).unwrap().matches(RP, &GET));
            assert_eq!(row.claim(TX, now).err(), Some(ClaimError::AlreadyConsumed));
        }
    }

    #[test]
    fn unrelated_request_cannot_burn_a_challenge_but_malformed_finish_does() {
        let mut row = issue(RP);
        for other in [
            Transaction {
                environment: Id::MAX,
                ..TX
            },
            Transaction {
                browser: Id::MIN,
                ..TX
            },
        ] {
            assert_eq!(
                row.claim(other, 101).err(),
                Some(ClaimError::ForeignTransaction)
            );
            assert!(!row.consumed);
        }
        // No client data available after the transaction was identified.
        let _malformed = row.claim(TX, 101).unwrap();
        assert!(row.consumed);
        assert_eq!(row.claim(TX, 102).err(), Some(ClaimError::AlreadyConsumed));
    }

    #[test]
    fn client_data_failures_are_terminal() {
        let mut changed = [42; 32];
        changed[31] ^= 1;
        for data in [
            ClientData {
                origin: "https://id.example.org",
                ..GET
            },
            ClientData {
                origin: "https://id.example.org:8443/",
                ..GET
            },
            ClientData {
                origin: "https://evil.example.org:8443",
                ..GET
            },
            ClientData {
                cross_origin: true,
                ..GET
            },
            ClientData {
                top_origin: Some(RP.origin),
                ..GET
            },
            ClientData {
                ceremony_type: "webauthn.create",
                ..GET
            },
            ClientData {
                challenge: &changed,
                ..GET
            },
            ClientData {
                challenge: &[42; 31],
                ..GET
            },
            ClientData {
                challenge: &[42; 33],
                ..GET
            },
        ] {
            let mut row = issue(RP);
            assert!(!row.claim(TX, 150).unwrap().matches(RP, &data));
            assert_eq!(row.claim(TX, 151).err(), Some(ClaimError::AlreadyConsumed));
        }
    }

    #[test]
    fn malformed_rp_is_rejected_even_if_both_fields_agree() {
        for host in [
            "",
            ".example.org",
            "a..example.org",
            "a.example.org.",
            "a b.example.org",
            "id.example.org\\other",
            "*.example.org",
            "-id.example.org",
            "id-.example.org",
            "id.example.org:8443",
            "id.example.org@other.example.org",
            &"a".repeat(64),
            &vec!["a".repeat(63); 4].join("."),
        ] {
            let origin = format!("https://{host}");
            let binding = Binding {
                rp_id: host,
                origin: &origin,
                ..RP
            };
            assert!(Challenge::issue(TX, binding, [42; 32], 100, 120).is_none());
        }
    }

    #[test]
    fn numeric_rp_is_rejected_at_issuance_and_after_restore() {
        for host in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "id.123",
            "0x7f000001",
            "127.0.0.0x1",
        ] {
            let origin = format!("https://{host}:8443");
            let binding = Binding {
                rp_id: host,
                origin: &origin,
                ..RP
            };
            assert!(Challenge::issue(TX, binding, [42; 32], 100, 120).is_none());
            let mut restored = issue(RP);
            restored.binding = binding;
            let data = ClientData {
                origin: &origin,
                ..GET
            };
            assert!(!restored.claim(TX, 101).unwrap().matches(binding, &data));
        }
        for host in ["localhost", "123.example.org", "id.example2"] {
            let origin = format!("https://{host}:8443");
            let binding = Binding {
                rp_id: host,
                origin: &origin,
                ..RP
            };
            let mut row = Challenge::issue(TX, binding, [42; 32], 100, 120).unwrap();
            assert!(row.claim(TX, 101).unwrap().matches(
                binding,
                &ClientData {
                    origin: &origin,
                    ..GET
                }
            ));
        }
    }

    #[test]
    fn challenge_mismatch_at_any_byte_is_terminal() {
        for index in 0..32 {
            let mut bytes = [42; 32];
            bytes[index] ^= 1;
            let mut row = issue(RP);
            let data = ClientData {
                challenge: &bytes,
                ..GET
            };
            assert!(!row.claim(TX, 101).unwrap().matches(RP, &data));
            assert_eq!(row.claim(TX, 102).err(), Some(ClaimError::AlreadyConsumed));
        }
    }

    #[test]
    fn exact_issuer_and_live_binding_are_required() {
        for bad in [
            Binding {
                rp_id: "example.org",
                ..RP
            },
            Binding {
                rp_id: "id.example.org:8443",
                ..RP
            },
            Binding {
                origin: "http://id.example.org:8443",
                ..RP
            },
            Binding {
                origin: "https://id.example.org:65536",
                ..RP
            },
            Binding {
                origin: "https://id.example.org:08443",
                ..RP
            },
            Binding {
                origin: "https://id.example.org:443",
                ..RP
            },
        ] {
            assert!(Challenge::issue(TX, bad, [42; 32], 100, 120).is_none());
            let mut restored = issue(RP);
            restored.binding = bad;
            assert!(!restored.claim(TX, 101).unwrap().matches(
                bad,
                &ClientData {
                    origin: bad.origin,
                    ..GET
                }
            ));
        }
        let moved = Binding {
            origin: "https://id.example.org",
            ..RP
        };
        let response = ClientData {
            origin: moved.origin,
            ..GET
        };
        assert!(issue(moved)
            .claim(TX, 101)
            .unwrap()
            .matches(moved, &response));
        assert!(!issue(RP).claim(TX, 101).unwrap().matches(moved, &response));
    }

    #[test]
    fn purpose_account_and_continuation_must_all_match() {
        use Purpose::*;
        let cases = [
            (DiscoverableSignIn, false),
            (AccountSignIn { account: Id::MIN }, false),
            (
                Enrollment {
                    account: Id::MIN,
                    session: Id::MAX,
                },
                true,
            ),
            (
                RecoveryEnrollment {
                    account: Id::MIN,
                    permit: Id::MAX,
                },
                true,
            ),
            (
                SecondFactor {
                    account: Id::MIN,
                    primary: Id::MAX,
                },
                false,
            ),
            (
                SecondFactor {
                    account: Id::MAX,
                    primary: Id::MAX,
                },
                false,
            ),
            (
                SecondFactor {
                    account: Id::MIN,
                    primary: Id::MIN,
                },
                false,
            ),
            (
                StepUp {
                    account: Id::MIN,
                    challenge: Id::MAX,
                },
                false,
            ),
            (
                StepUp {
                    account: Id::MIN,
                    challenge: Id::MIN,
                },
                false,
            ),
        ];
        let create = ClientData {
            ceremony_type: "webauthn.create",
            ..GET
        };
        for (purpose, registration) in cases {
            let binding = Binding { purpose, ..RP };
            for (current, _) in cases {
                for data in [&GET, &create] {
                    let result = issue(binding).claim(TX, 101).unwrap().matches(
                        Binding {
                            purpose: current,
                            ..RP
                        },
                        data,
                    );
                    assert_eq!(
                        result,
                        purpose == current
                            && registration == (data.ceremony_type == "webauthn.create")
                    );
                }
            }
        }
    }
}

#[test]
fn rp_scopes_are_symmetric_and_malformed_hosts_conflict() {
    use super::challenge::rp_ids_overlap;
    for (a, b, overlap) in [
        ("example.org", "example.org", true),
        ("example.org", "admin.example.org", true),
        ("example.org", "id.admin.example.org", true),
        ("example.org", "notexample.org", false),
        ("login.example.org", "admin.example.org", false),
        ("xn--bcher-kva.example", "id.xn--bcher-kva.example", true),
        ("xn--bcher-kva.example", "other.example", false),
    ] {
        assert_eq!(rp_ids_overlap(a, b), overlap);
        assert_eq!(rp_ids_overlap(b, a), overlap);
    }
    for bad in [
        "",
        "A.org",
        "a.org.",
        ".a.org",
        "a..org",
        "-a.org",
        "a-.org",
        "a_b.org",
        "bücher.org",
        "a.org:443",
        "127.0.0.1",
        "127.1",
        "0x7f000001",
        "::1",
        "[::1]",
        &"x".repeat(64),
        &vec!["x".repeat(63); 4].join("."),
    ] {
        assert!(rp_ids_overlap(bad, "other.example"));
        assert!(rp_ids_overlap("other.example", bad));
    }
}

#[test]
fn six_digit_codes_preserve_leading_zeros_and_reject_malformed_inputs() {
    use super::totp::{code_matches, truncate_six};
    assert!(code_matches(0, b"000000"));
    assert!(code_matches(999_999, b"999999"));
    assert!(!code_matches(1_000_000, b"000000"));
    assert!(code_matches(123, b"000123"));
    for bytes in [
        &b"123"[..],
        b"0000123",
        b" 00123",
        b"00012\xff",
        b"000124",
        b"100123",
    ] {
        assert!(!code_matches(123, bytes));
    }
    for n in 0..=64 {
        assert_eq!(truncate_six(&[0; 64][..n]).is_some(), matches!(n, 20 | 32));
    }
}
