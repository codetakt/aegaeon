mod http;
use super::*;
#[test]
fn backoff_is_exponential_and_bounded() {
    assert_eq!(
        (0..8).map(rate::backoff_seconds).collect::<Vec<_>>(),
        vec![1, 2, 4, 8, 16, 32, 64, 64]
    );
    assert_eq!(rate::backoff_seconds(i32::MAX), 64);
    assert_eq!(rate::backoff_seconds(-1), 1);
}
#[test]
fn seed_manual_encoding_matches_rfc4648() {
    assert_eq!(&*pending::seed_base32(b"foobar"), "MZXW6YTBOI");
}
#[test]
fn pending_cookie_is_authenticated_scoped_expiring_and_not_plaintext() {
    let keys = TotpKeys::fixture();
    let password = LocalCredentialAuthority::new_v2_password_only(
        "https://issuer.example".into(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        "user".into(),
        1,
        uuid::Uuid::new_v4(),
        1,
    )
    .unwrap();
    let p = Pending {
        purpose: Purpose::Enroll,
        password,
        expires: 300,
        primary_time: 100,
        csrf: "c".repeat(43),
        original_csrf: "o".repeat(43),
        identifier: "user@example.com".into(),
        return_to: None,
        requested_acr: None,
        expected: None,
        seed: b"a secret seed that must stay private".to_vec(),
        sha1: false,
        device: "d".repeat(43),
    };
    let raw = p.seal(&keys, "https://issuer.example").unwrap();
    assert!(!raw.contains("secret"));
    assert_eq!(
        Pending::open(&raw, &keys, "https://issuer.example", 100)
            .unwrap()
            .seed,
        p.seed
    );
    assert!(Pending::open(&raw, &keys, "https://other.example", 100).is_err());
    assert!(Pending::open(&raw, &keys, "https://issuer.example", 300).is_err());
    let mut changed = raw.into_bytes();
    let i = changed.len() - 8;
    changed[i] = if changed[i] == b'A' { b'B' } else { b'A' };
    assert!(Pending::open(
        std::str::from_utf8(&changed).unwrap(),
        &keys,
        "https://issuer.example",
        100
    )
    .is_err());
}
#[test]
fn enrollment_entropy_failure_never_releases_partial_seed() {
    let failed = generate_seed(false, |bytes| {
        bytes[..4].copy_from_slice(b"part");
        Err(())
    });
    assert!(failed.is_err());
    let successful = generate_seed(false, |bytes| {
        bytes.fill(37);
        Ok(())
    })
    .unwrap();
    assert_eq!(successful.len(), 32);
    assert!(successful.iter().all(|b| *b == 37));
}
#[test]
fn configured_account_lockout_limits_are_preserved_and_invalid_bounds_rejected() {
    let mut p = aegaeon_pure::local_auth::policy::LocalAuthPolicy::default();
    assert_eq!(factor_limits(&p).unwrap().1.get(), 900);
    p.recovery_lockout.max_failed_attempts = 7;
    p.recovery_lockout.lockout_duration_secs = 1800;
    let (failures, duration) = factor_limits(&p).unwrap();
    assert_eq!((failures.get(), duration.get()), (7, 1800));
    p.recovery_lockout.max_failed_attempts = 0;
    assert!(factor_limits(&p).is_err());
    p.recovery_lockout.max_failed_attempts = 1;
    p.recovery_lockout.lockout_duration_secs = u64::MAX;
    assert!(factor_limits(&p).is_err());
    p.recovery_lockout.lockout_duration_secs = 0;
    assert!(factor_limits(&p).is_err());
}
