//! Offline fixtures generated independently with Python cryptography. No
//! private keys. Fixed UTC clock, synthetic root, issuer and metadata signer.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{collections::BTreeMap, sync::LazyLock};

const NOW: i64 = 1798761600;
const ID: Aaguid = [
    0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0xab, 0xcd, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
];
const CHALLENGE: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
fn v(name: &str) -> &'static [u8] {
    static VECTORS: LazyLock<BTreeMap<String, Vec<u8>>> = LazyLock::new(|| {
        let fields: BTreeMap<String, String> =
            serde_json::from_str(include_str!("vectors.json")).unwrap();
        fields
            .into_iter()
            .map(|(k, value)| (k, STANDARD.decode(value).unwrap()))
            .collect()
    });
    &VECTORS[name]
}

fn ordinary(admin: bool) -> Context<'static> {
    Context {
        binding: Binding {
            rp_id: if admin {
                "admin.example.org"
            } else {
                "example.org"
            },
            origin: if admin {
                "https://admin.example.org"
            } else {
                "https://example.org"
            },
            purpose: Purpose::Enrollment {
                account: 1.try_into().unwrap(),
                session: 2.try_into().unwrap(),
            },
        },
        challenge: &CHALLENGE,
        require_uv: true,
        allowed_algorithms: &[Algorithm::Es256, Algorithm::Es384, Algorithm::Ed25519],
        now: NOW,
        policy: Policy::Ordinary(Trust {
            roots: &[],
            crls: &[],
        }),
    }
}

fn assertion<'a>(host: &str, raw: &'a [u8], signature: &'a [u8]) -> Assertion<'a> {
    Assertion {
        credential_id: b"id",
        client_data: v(&format!("{host}_get")),
        authenticator_data: raw,
        signature,
    }
}
fn stored<'a>(reg: &'a Registration<'a>) -> Stored<'a> {
    Stored {
        id: reg.credential.id,
        key: reg.credential.key,
        eligible: reg.state.backup.eligible,
        counter: reg.state.counter,
        hardware: reg.hardware.as_ref(),
    }
}

#[test]
fn same_adapter_for_both_rps_and_all_algorithms() {
    assert_ordinary_passkey_vectors(Trust {
        roots: &[],
        crls: &[],
    });
}

pub(crate) fn assert_ordinary_passkey_vectors(trust: Trust<'_>) {
    for label in ["p256", "p384", "ed", "admin"] {
        let mut context = Context {
            policy: Policy::Ordinary(trust),
            ..ordinary(label == "admin")
        };
        let host = context.binding.rp_id;
        let client = v(&format!("{host}_create"));
        let object = v(&format!("{label}_self"));
        let reg = context
            .register(client, object, Conveyance::Direct)
            .unwrap();
        assert!(reg.hardware.is_none());
        let mut altered = client.to_vec();
        altered.push(b' ');
        assert!(context
            .register(&altered, object, Conveyance::Direct)
            .is_none());
        assert!(ordinary(label != "admin")
            .register(client, object, Conveyance::None)
            .is_none());
        context.binding.purpose = Purpose::DiscoverableSignIn;
        let raw = [&sha256_digest(host.as_bytes())[..], &[5, 0, 0, 0, 1]].concat();
        let sig = v(&format!("{label}_get"));
        let state = context
            .authenticate(&stored(&reg), &assertion(host, &raw, sig))
            .unwrap();
        assert_eq!(state.counter, 1);
        assert!(state.user_verified);
        let mut changed = sig.to_vec();
        changed[0] ^= 1;
        assert!(context
            .authenticate(&stored(&reg), &assertion(host, &raw, &changed))
            .is_none());
        assert!(context
            .authenticate(&stored(&reg), &assertion(host, &raw, v("fixed")))
            .is_none());
        let mut previous = stored(&reg);
        previous.counter = 1;
        assert!(context
            .authenticate(&previous, &assertion(host, &raw, sig))
            .is_none());
    }
}

#[test]
fn registration_enforces_offered_credential_algorithms() {
    let client = v("example.org_create");
    let mut context = ordinary(false);
    context.allowed_algorithms = &[Algorithm::Ed25519];
    for label in ["p256_self", "p384_self", "ed_self"] {
        assert_eq!(
            context
                .register(client, v(label), Conveyance::Direct)
                .is_some(),
            label == "ed_self"
        );
    }
    context.allowed_algorithms = &[];
    for label in ["p256_self", "p384_self", "ed_self"] {
        assert!(context
            .register(client, v(label), Conveyance::Direct)
            .is_none());
    }
}

fn append(out: &mut Vec<u8>, value: &[u8]) {
    if value.len() < 256 {
        out.extend([0x58, value.len() as u8]);
    } else {
        out.push(0x59);
        out.extend((value.len() as u16).to_be_bytes());
    }
    out.extend(value);
}
fn packed(leaf: &str, issuer: &str, backup: bool) -> Vec<u8> {
    let signature = v(if backup { "backup_sig" } else { "full_sig" });
    packed_with_signature(leaf, issuer, backup, signature)
}

fn packed_with_signature(leaf: &str, issuer: &str, backup: bool, signature: &[u8]) -> Vec<u8> {
    packed_with_chain(&[leaf, issuer], backup, signature)
}

fn packed_with_chain(chain: &[&str], backup: bool, signature: &[u8]) -> Vec<u8> {
    let mut object = b"\xa3cfmtfpackedgattStmt\xa3calg\x26csig".to_vec();
    append(&mut object, signature);
    object.extend(b"cx5c");
    object.push(0x80 + u8::try_from(chain.len()).unwrap());
    for name in chain {
        append(&mut object, v(name));
    }
    object.extend(b"hauthData");
    let mut data = v("auth").to_vec();
    if backup {
        data[32] |= 8;
    }
    append(&mut object, &data);
    object
}

#[test]
fn packed_printable_subject_keeps_the_same_profile_checks() {
    let mut context = ordinary(false);
    let roots = [v("printable_root")];
    let crls = [v("printable_crl")];
    context.policy = Policy::Ordinary(Trust {
        roots: &roots,
        crls: &crls,
    });
    let accepts = |leaf| {
        let object = packed_with_signature(leaf, "printable_root", false, v("printable_sig"));
        context
            .register(v("example.org_create"), &object, Conveyance::Direct)
            .is_some()
    };
    assert!(accepts("printable"));
    assert!(!accepts("printable_wrong_ou"));
    assert!(!accepts("printable_blank"));
    assert!(!accepts("printable_invalid"));
}

#[test]
fn full_signature_profile_chain_and_revocation_are_independent_requirements() {
    let verify = |raw: &[u8], root: &str, crls: &[&[u8]]| {
        let mut context = ordinary(false);
        let roots = [v(root)];
        context.policy = Policy::Ordinary(Trust {
            roots: &roots,
            crls,
        });
        context
            .register(v("example.org_create"), raw, Conveyance::Direct)
            .is_some_and(|r| r.hardware.is_none())
    };
    let lists = [v("root_crl"), v("issuer_crl")];
    let mut full = packed("leaf", "ca", false);
    assert!(verify(&full, "root", &lists));
    assert!(verify(&packed("plain", "ca", false), "root", &lists));
    for name in [
        "bad_ou",
        "bad_id",
        "critical",
        "bad_der",
        "swapped",
        "expired",
        "bad_usage",
        "no_bc",
    ] {
        assert!(
            !verify(&packed(name, "ca", false), "root", &lists),
            "{name}"
        );
    }
    assert!(!verify(&packed("leaf", "not_ca", false), "root", &lists));
    assert!(!verify(&full, "pathlen", &lists));
    assert!(!verify(&full, "mds_root", &lists));
    for list in ["revoked", "stale", "future"] {
        assert!(!verify(&full, "root", &[lists[0], v(list)]));
    }
    assert!(!verify(&full, "root", &[v("revoked_ca"), lists[1]]));
    assert!(!verify(&full, "root", &lists[1..]));
    assert!(!verify(&full, "root", &[]));
    let mut broken = lists[1].to_vec();
    *broken.last_mut().unwrap() ^= 1;
    assert!(!verify(&full, "root", &[lists[0], &broken]));
    let pos = full
        .windows(v("full_sig").len())
        .position(|s| s == v("full_sig"))
        .unwrap();
    full[pos + 6] ^= 1;
    assert!(!verify(&full, "root", &lists));
}

#[test]
fn unrelated_incomplete_models_never_qualify_or_block_a_complete_model() {
    let trust = Trust {
        roots: &[v("mixed_root")],
        crls: &[v("mixed_crl")],
    };
    let snapshot = Snapshot::verify(v("mixed"), 6, NOW, trust).unwrap();
    for missing in [[1; 16], [2; 16]] {
        let evidence = snapshot.evidence(&missing, NOW).unwrap();
        assert!(evidence.current && !evidence.protected);
    }
    let qualification = Qualification {
        model: ID,
        digest: snapshot.digest(),
        non_exportable: true,
    };
    let mut context = ordinary(false);
    context.allowed_algorithms = &[Algorithm::Ed25519];
    let lists = [v("root_crl"), v("issuer_crl")];
    context.policy = Policy::RequireHardware(HardwarePolicy {
        snapshot: &snapshot,
        qualification: &qualification,
        attestation_crls: &lists,
        models: Models {
            allow: &[ID],
            deny: &[],
        },
    });
    // The attestation signature is ES256. The credential itself is Ed25519.
    let full = packed("leaf", "ca", false);
    let client = v("example.org_create");
    let mut reg = context.register(client, &full, Conveyance::Direct).unwrap();
    let proof = reg.hardware.as_mut().unwrap();
    assert_eq!(proof.aaguid(), &ID);
    assert_eq!(proof.certificates(), &[v("leaf"), v("ca")]);
    assert!(proof.requested() == Conveyance::Direct);

    // Simulate a stored chain that lost the model binding. The plain leaf
    // is valid under the same issuer and key, but cannot renew provenance.
    let plain = packed("plain", "ca", false);
    assert!(context
        .register(client, &plain, Conveyance::Direct)
        .is_none());
    let parsed = attestation::parse(&plain, &sha256_digest(b"example.org"), true).unwrap();
    let Statement::Full { chain, .. } = parsed.statement else {
        panic!("expected full packed")
    };
    context.binding.purpose = Purpose::DiscoverableSignIn;
    let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
    let signed = assertion("example.org", &raw, v("ed_get"));
    assert!(context.authenticate(&stored(&reg), &signed).is_some());
    reg.hardware.as_mut().unwrap().chain = chain.certificates().to_vec();
    assert!(context.authenticate(&stored(&reg), &signed).is_none());
}

#[test]
fn unusable_anchor_does_not_hide_a_later_trusted_root() {
    // Leave TBSCertificate intact but invalidate the outer signature tag.
    let mut bad = v("mds_root").to_vec();
    let marker = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03";
    let pos = bad.windows(marker.len()).position(|w| w == marker).unwrap();
    bad[pos + marker.len() - 1] = 4;
    assert!(
        webpki::anchor_from_trusted_cert(&rustls_pki_types::CertificateDer::from(bad.as_slice()))
            .is_err()
    );
    let accepts = |roots: &[&[u8]]| {
        Snapshot::verify(
            v("blob"),
            6,
            NOW,
            Trust {
                roots,
                crls: &[v("mds_crl")],
            },
        )
        .is_some()
    };
    assert!(!accepts(&[bad.as_slice(), v("root")]));
    assert!(accepts(&[bad.as_slice(), v("root"), v("mds_root")]));
}

#[test]
fn offline_signed_metadata_profile_and_exact_cutoff() {
    let roots = [v("mds_root")];
    let crls = [v("mds_crl")];
    let trust = Trust {
        roots: &roots,
        crls: &crls,
    };
    let cutoff = NOW + 31 * 86400;
    for name in ["blob", "es384", "ps256", "rs256"] {
        let snapshot =
            Snapshot::verify(v(name), 6, cutoff - 1, trust).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(snapshot.serial(), 7);
        assert_eq!(snapshot.digest(), sha256_digest(v(name)));
        assert!(snapshot.evidence(&ID, cutoff).is_none_or(|m| !m.current));
    }
    for (name, serial, now) in [
        ("url", 6, NOW),
        ("blob", 7, NOW),
        ("blob", 8, NOW),
        ("blob", 6, cutoff),
        ("blob", 6, cutoff + 1),
    ] {
        assert!(Snapshot::verify(v(name), serial, now, trust).is_none());
    }
    let mut blob = v("blob").to_vec();
    let offset = blob.len() - 5;
    blob[offset] = if blob[offset] == b'A' { b'B' } else { b'A' };
    assert!(Snapshot::verify(&blob, 0, NOW, trust).is_none());
    assert!(Snapshot::verify(
        v("blob"),
        0,
        NOW,
        Trust {
            roots: &roots,
            crls: &[v("revoked_signer")]
        }
    )
    .is_none());
    assert!(Snapshot::verify(
        v("blob"),
        0,
        NOW,
        Trust {
            roots: &[v("root")],
            crls: &crls
        }
    )
    .is_none());
}

#[test]
fn hardware_requires_positive_evidence_at_both_ceremonies() {
    let trust = Trust {
        roots: &[v("mds_root")],
        crls: &[v("mds_crl")],
    };
    let crls = [v("root_crl"), v("issuer_crl")];
    let full = packed("leaf", "ca", false);
    let client = v("example.org_create");
    let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
    for name in [
        "REVOKED",
        "USER_VERIFICATION_BYPASS",
        "ATTESTATION_KEY_COMPROMISE",
        "USER_KEY_REMOTE_COMPROMISE",
        "USER_KEY_PHYSICAL_COMPROMISE",
        "software",
    ] {
        let snapshot = Snapshot::verify(v(name), 6, NOW, trust).unwrap();
        assert!(snapshot.evidence(&[1; 16], NOW).is_none());
        // The five blocking reports take effect the following UTC day.
        assert!(!snapshot.attestation_roots().is_empty(), "{name}");
        let current = Snapshot::verify(v(name), 6, NOW + 86400, trust).unwrap();
        assert_eq!(
            current.attestation_roots().is_empty(),
            name != "software",
            "{name}"
        );
        let qualification = Qualification {
            model: ID,
            digest: snapshot.digest(),
            non_exportable: true,
        };
        let mut context = ordinary(false);
        context.policy = Policy::RequireHardware(HardwarePolicy {
            snapshot: &snapshot,
            qualification: &qualification,
            attestation_crls: &crls,
            models: Models {
                allow: &[ID],
                deny: &[],
            },
        });
        let result = context.register(client, &full, Conveyance::Direct);
        if name == "software" {
            assert!(result.is_none());
            continue;
        }
        // A dedicated anchor never excuses an invalid extension.
        for leaf in ["bad_id", "critical", "bad_der"] {
            assert!(
                context
                    .register(client, &packed(leaf, "ca", false), Conveyance::Direct)
                    .is_none(),
                "{leaf}"
            );
        }
        let reg = result.unwrap();
        assert!(reg.hardware.is_some());
        assert!(context.register(client, &full, Conveyance::None).is_none());
        assert!(context
            .register(client, &packed("leaf", "ca", true), Conveyance::Direct)
            .is_none());
        assert!(context
            .register(client, v("ed_self"), Conveyance::Direct)
            .is_none());
        let mut none = b"\xa3cfmtdnonegattStmt\xa0hauthData".to_vec();
        append(&mut none, v("auth"));
        assert!(context
            .register(client, &none, Conveyance::Direct)
            .is_none());
        assert!(ordinary(false)
            .register(client, &none, Conveyance::None)
            .unwrap()
            .hardware
            .is_none());
        context.now += 86400;
        assert!(context
            .register(client, &full, Conveyance::Direct)
            .is_none());
        context.binding.purpose = Purpose::DiscoverableSignIn;
        let verify = |c: &Context<'_>| {
            c.authenticate(&stored(&reg), &assertion("example.org", &raw, v("ed_get")))
        };
        assert!(verify(&context).is_none());
        context.now -= 1;
        assert!(verify(&context).is_some());
        if let Policy::RequireHardware(ref mut policy) = context.policy {
            policy.models.deny = &[ID];
        }
        assert!(verify(&context).is_none());
    }
}

#[test]
fn rfc6238_appendix_b_six_digit_suffixes() {
    use aegaeon_crypto::mac::{HmacSha1CompatKey, TotpCompatibility, TotpKey};
    use aegaeon_pure::local_auth::totp::{code_matches, truncate_six};
    let policy = TotpCompatibility::from_policy(true, true);
    let compat = HmacSha1CompatKey::new(b"12345678901234567890", &policy).unwrap();
    let normal = TotpKey::new(b"12345678901234567890123456789012").unwrap();
    for (seconds, sha1, sha256) in [
        (59, b"287082", b"119246"),
        (1_111_111_109, b"081804", b"084774"),
        (1_111_111_111, b"050471", b"062674"),
        (1_234_567_890, b"005924", b"819424"),
        (2_000_000_000, b"279037", b"698825"),
        (20_000_000_000, b"353130", b"737706"),
    ] {
        let step = seconds / 30;
        assert!(code_matches(truncate_six(&compat.tag(step)).unwrap(), sha1));
        assert!(code_matches(
            truncate_six(&normal.tag(step)).unwrap(),
            sha256
        ));
    }
}

fn batch_snapshot(name: &str) -> Snapshot<'static> {
    static ROOTS: LazyLock<[&[u8]; 1]> = LazyLock::new(|| [v("batch_mds_root")]);
    static CRLS: LazyLock<[&[u8]; 1]> = LazyLock::new(|| [v("batch_mds_crl")]);
    let trust = Trust {
        roots: &*ROOTS,
        crls: &*CRLS,
    };
    Snapshot::verify(v(name), 6, NOW, trust).unwrap()
}

fn batch_context<'a>(
    snapshot: &'a Snapshot<'a>,
    qualification: &'a Qualification,
    crls: &'a [&'a [u8]],
) -> Context<'a> {
    Context {
        policy: Policy::RequireHardware(HardwarePolicy {
            snapshot,
            qualification,
            attestation_crls: crls,
            models: Models {
                allow: &[ID],
                deny: &[],
            },
        }),
        ..ordinary(false)
    }
}

#[test]
fn only_the_terminating_anchor_can_establish_exclusivity() {
    let lists = [v("batch_root_crl"), v("batch_issuer_crl")];
    let plain = packed_with_signature("batch_plain", "batch_ca", false, v("batch_sig"));
    let full = packed_with_signature("batch_leaf", "batch_ca", false, v("batch_sig"));
    let client = v("example.org_create");
    let ordinary = Context {
        policy: Policy::Ordinary(Trust {
            roots: &[v("batch_root")],
            crls: &lists,
        }),
        ..ordinary(false)
    };
    assert!(ordinary
        .register(client, &plain, Conveyance::Direct)
        .unwrap()
        .hardware
        .is_none());

    // The U2F entry has no AAGUID. Its reissued CA has a different
    // serial and expiry but the same subject and public key. An unrelated
    // dedicated anchor in the claimed model must not authorize this path.
    for (name, exclusive) in [
        ("batch_dedicated", true),
        ("batch_intermediate", true),
        ("batch_u2f", false),
        ("batch_reissued", false),
        ("batch_unreadable", false),
    ] {
        let snapshot = batch_snapshot(name);
        let qualification = Qualification {
            model: ID,
            digest: snapshot.digest(),
            non_exportable: true,
        };
        let context = batch_context(&snapshot, &qualification, &lists);
        let register = |object| {
            context
                .register(client, object, Conveyance::Direct)
                .and_then(|r| r.hardware)
        };
        assert!(register(&full).is_some(), "{name}");
        assert_eq!(register(&plain).is_some(), exclusive, "{name}");
    }
}

#[test]
fn hardware_anchor_order_preserves_model_binding_and_revocation() {
    // Both paths verify the same leaf without an AAGUID extension. Only
    // the intermediate is exclusive: a U2F entry also lists the root.
    let trust = Trust {
        roots: &[v("order_mds_root")],
        crls: &[v("order_mds_crl")],
    };
    let plain = packed_with_chain(
        &["batch_plain", "batch_ca", "batch_root"],
        false,
        v("batch_sig"),
    );
    let client = v("example.org_create");
    let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
    let signed = assertion("example.org", &raw, v("ed_get"));
    let root_crl = v("batch_root_crl");
    let lists = [root_crl, v("batch_issuer_crl")];
    for order in ["shared_first", "exclusive_first"] {
        let snapshot = Snapshot::verify(v(order), 6, NOW, trust).unwrap();
        let qualification = Qualification {
            model: ID,
            digest: snapshot.digest(),
            non_exportable: true,
        };
        let reg = batch_context(&snapshot, &qualification, &lists)
            .register(client, &plain, Conveyance::Direct)
            .expect(order);
        let credential = stored(&reg);
        for (issuer, accepted) in [
            (Some("batch_late_crl"), true),
            (Some("batch_serial_revoked"), false),
            (Some("batch_elapsed_crl"), false),
            (None, false),
        ] {
            let mut crls = vec![root_crl];
            crls.extend(issuer.map(v));
            let mut context = batch_context(&snapshot, &qualification, &crls);
            context.now = NOW + 2 * 86_400;
            assert_eq!(
                context
                    .register(client, &plain, Conveyance::Direct)
                    .is_some(),
                accepted,
                "{order} {issuer:?}"
            );
            context.binding.purpose = Purpose::DiscoverableSignIn;
            assert_eq!(
                context.authenticate(&credential, &signed).is_some(),
                accepted,
                "{order} {issuer:?}"
            );
        }
    }
}

#[test]
fn batch_expiry_is_distinct_from_current_revocation_and_metadata() {
    let client = v("example.org_create");
    let short = packed_with_signature("batch_short", "batch_ca", false, v("batch_sig"));
    let snapshot = batch_snapshot("batch_dedicated");
    let qualification = Qualification {
        model: ID,
        digest: snapshot.digest(),
        non_exportable: true,
    };
    let lists = [v("batch_root_crl"), v("batch_issuer_crl")];
    let mut context = batch_context(&snapshot, &qualification, &lists);
    let reg = context
        .register(client, &short, Conveyance::Direct)
        .unwrap();
    assert_eq!(reg.hardware.as_ref().unwrap().registered_at(), NOW);
    let later = NOW + 2 * 86_400;
    context.now = later;
    assert!(context
        .register(client, &short, Conveyance::Direct)
        .is_none());

    let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
    let signed = assertion("example.org", &raw, v("ed_get"));
    for (blob, issuer_crl, accepted) in [
        ("batch_dedicated", "batch_late_crl", true),
        ("batch_dedicated", "batch_serial_revoked", false),
        ("batch_dedicated", "batch_elapsed_crl", false),
        ("batch_dedicated", "batch_not_yet_crl", false),
        ("batch_revoked_mds", "batch_late_crl", false),
        ("batch_elapsed_mds", "batch_late_crl", false),
    ] {
        let current = batch_snapshot(blob);
        let qualified = Qualification {
            model: ID,
            digest: current.digest(),
            non_exportable: true,
        };
        let crls = [v("batch_root_crl"), v(issuer_crl)];
        let mut get = batch_context(&current, &qualified, &crls);
        get.binding.purpose = Purpose::DiscoverableSignIn;
        get.now = later;
        assert_eq!(
            get.authenticate(&stored(&reg), &signed).is_some(),
            accepted,
            "{blob} {issuer_crl}"
        );
    }
}

#[test]
fn packed_subject_allows_multiple_attributes_per_rdn() {
    let context = Context {
        policy: Policy::Ordinary(Trust {
            roots: &[v("renew_root")],
            crls: &[v("renew_root_crl"), v("renew_issuer_crl")],
        }),
        ..ordinary(false)
    };
    for (leaf, valid) in [
        ("renew_rdn", true),
        ("renew_duplicate", false),
        ("renew_wrong", false),
    ] {
        let packed = packed_with_signature(leaf, "renew_issuer", false, v("renew_sig"));
        let result = context.register(v("example.org_create"), &packed, Conveyance::Direct);
        assert_eq!(result.is_some(), valid, "{leaf}");
    }
}

#[test]
fn trusted_intermediate_terminates_the_supplied_chain() {
    let snapshot = batch_snapshot("batch_intermediate");
    let qualification = Qualification {
        model: ID,
        digest: snapshot.digest(),
        non_exportable: true,
    };
    let lists = [v("batch_issuer_crl")];
    let context = batch_context(&snapshot, &qualification, &lists);
    let client = v("example.org_create");
    let full = packed_with_chain(
        &["batch_plain", "batch_ca", "batch_root"],
        false,
        v("batch_sig"),
    );
    let reg = context.register(client, &full, Conveyance::Direct).unwrap();
    assert_eq!(reg.hardware.unwrap().certificates().len(), 3);

    // A certificate below the anchor cannot be ignored. The same chain
    // under a higher trust point must also have a CRL for the intermediate.
    let extra = packed_with_chain(
        &["batch_plain", "ca", "batch_ca", "batch_root"],
        false,
        v("batch_sig"),
    );
    assert!(context
        .register(client, &extra, Conveyance::Direct)
        .is_none());
    let roots = [v("batch_root")];
    let ordinary = Context {
        policy: Policy::Ordinary(Trust {
            roots: &roots,
            crls: &lists,
        }),
        ..ordinary(false)
    };
    assert!(ordinary
        .register(client, &full, Conveyance::Direct)
        .is_none());

    let shared = batch_snapshot("batch_reissued");
    let shared_qualification = Qualification {
        model: ID,
        digest: shared.digest(),
        non_exportable: true,
    };
    let both = [v("batch_issuer_crl"), v("batch_root_crl")];
    let blocked = batch_context(&shared, &shared_qualification, &both);
    assert!(blocked
        .register(client, &full, Conveyance::Direct)
        .is_none());
}

#[test]
fn refresh_signing_crls_keeps_the_verified_snapshot_and_serial_floor() {
    let roots = [v("renew_signing_root")];
    let early = [v("renew_early")];
    let trust = Trust {
        roots: &roots,
        crls: &early,
    };
    let blob = v("renew_blob");
    let load = || Snapshot::verify(blob, 6, NOW, trust).unwrap();
    let snapshot = load();
    let serial = snapshot.serial();
    let qualification = Qualification {
        model: ID,
        digest: snapshot.digest(),
        non_exportable: true,
    };
    let lists = [v("batch_issuer_crl")];
    let object = packed_with_chain(
        &["batch_plain", "batch_ca", "batch_root"],
        false,
        v("batch_sig"),
    );
    let reg = batch_context(&snapshot, &qualification, &lists)
        .register(v("example.org_create"), &object, Conveyance::Direct)
        .unwrap();
    let later = NOW + 2 * 86_400;
    let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
    let assertion = assertion("example.org", &raw, v("ed_get"));
    let accepts = |active: &Snapshot<'_>, now| {
        let mut get = batch_context(active, &qualification, &lists);
        get.binding.purpose = Purpose::DiscoverableSignIn;
        get.now = now;
        get.authenticate(&stored(&reg), &assertion).is_some()
    };
    assert!(accepts(&snapshot, NOW));
    assert!(!accepts(&snapshot, later));
    let current = [v("renew_replacement")];
    assert!(Snapshot::verify(
        blob,
        serial,
        later,
        Trust {
            roots: &roots,
            crls: &current
        }
    )
    .is_none());
    let refreshed = snapshot.refresh_signing_crls(&current, later).unwrap();
    assert_eq!(refreshed.serial(), serial);
    assert_eq!(refreshed.digest(), qualification.digest);
    assert!(accepts(&refreshed, later));
    assert!(!accepts(&refreshed, later - 1));
    assert!(!accepts(&refreshed, NOW + 20 * 86_400));
    for name in [
        "renew_early",
        "renew_future",
        "renew_revoked",
        "renew_foreign",
        "batch_issuer_crl",
    ] {
        assert!(
            load().refresh_signing_crls(&[v(name)], later).is_none(),
            "{name}"
        );
    }
    assert!(load().refresh_signing_crls(&[], later).is_none());
    assert!(load().refresh_signing_crls(&early, NOW - 1).is_none());
    assert!(load()
        .refresh_signing_crls(&[v("renew_future")], NOW + 31 * 86_400)
        .is_none());
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_webauthn_factor_storage() -> anyhow::Result<()> {
    use crate::local_credentials::factors::{tests::in_database, FactorError, FactorKind};
    in_database(async |admin, first, peer| {
        let (a, b) = tokio::join!(first.webauthn_handle(), peer.webauthn_handle());
        let handle = a?;
        assert_eq!(handle, b?);
        let located = crate::local_credentials::factors::AccountFactors::from_webauthn_handle(
            first.pool_for_test(),
            first.environment,
            &handle,
        )
        .await?;
        assert_eq!(located.user, first.user);
        let enrollment = Purpose::Enrollment {
            account: first.user.as_u128().try_into()?,
            session: 2.try_into()?,
        };
        let mut context = ordinary(false);
        context.binding.purpose = enrollment;
        let factor = first
            .register_webauthn(
                &context,
                v("example.org_create"),
                v("counter_registration"),
                Conveyance::None,
                None,
            )
            .await?;
        context.binding.purpose = Purpose::DiscoverableSignIn;
        let raw = |flags: u8, count: u32| {
            [
                &sha256_digest(b"example.org")[..],
                &[flags],
                &count.to_be_bytes(),
            ]
            .concat()
        };
        let zero = raw(13, 0);
        let zero = assertion("example.org", &zero, v("counter_zero"));
        assert!(matches!(
            peer.assert_webauthn(&context, &zero, Some(&[0; 32])).await,
            Err(FactorError::Invalid)
        ));
        let (a, b) = tokio::join!(
            first.assert_webauthn(&context, &zero, Some(&handle)),
            peer.assert_webauthn(&context, &zero, Some(&handle))
        );
        assert_eq!(a?.0, factor);
        assert_eq!(b?.1.counter, 0);
        let one = raw(29, 1);
        let signed = assertion("example.org", &one, v("counter_one"));
        let (a, b) = tokio::join!(
            first.assert_webauthn(&context, &signed, Some(&handle)),
            peer.assert_webauthn(&context, &signed, Some(&handle))
        );
        let ok = match (a, b) {
            (Ok(value), Err(FactorError::SuspectedClone))
            | (Err(FactorError::SuspectedClone), Ok(value)) => value,
            _ => anyhow::bail!("counter advance must have one winner"),
        };
        assert!(ok.1.backup.backed_up);
        assert!(matches!(
            first.assert_webauthn(&context, &zero, Some(&handle)).await,
            Err(FactorError::SuspectedClone)
        ));
        let last = raw(13, u32::MAX - 1);
        let state = first
            .assert_webauthn(
                &context,
                &assertion("example.org", &last, v("counter_last")),
                Some(&handle),
            )
            .await?
            .1;
        assert_eq!(state.counter, u32::MAX - 1);
        let max = raw(29, u32::MAX);
        for (signature, error) in [
            ("counter_last", FactorError::Invalid),
            ("counter_exhausted", FactorError::Exhausted),
        ] {
            let result = peer
                .assert_webauthn(
                    &context,
                    &assertion("example.org", &max, v(signature)),
                    Some(&handle),
                )
                .await;
            assert_eq!(result.err(), Some(error));
        }
        let row: (i64, bool) = sqlx::query_as(
            "SELECT sign_count,backup_state FROM aegaeon.end_user_webauthn_credentials",
        )
        .fetch_one(admin)
        .await?;
        assert_eq!(row, (4294967294, false));
        for change in [
            "backup_eligible=false",
            "sign_count=0",
            "sign_count=4294967295",
        ] {
            assert!(sqlx::query(&format!(
                "UPDATE aegaeon.end_user_webauthn_credentials SET {change}"
            ))
            .execute(admin)
            .await
            .is_err());
        }
        first.revoke(FactorKind::WebAuthn, factor, NOW - 1).await?;
        assert!(matches!(
            peer.assert_webauthn(&context, &zero, Some(&handle)).await,
            Err(FactorError::Invalid)
        ));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn pg_webauthn_hardware_storage() -> anyhow::Result<()> {
    use crate::local_credentials::factors::{tests::in_database, FactorError};
    in_database(async |_, first, peer| {
        let handle = first.webauthn_handle().await?;
        let snapshot = batch_snapshot("batch_dedicated");
        let qualification = Qualification {
            model: ID,
            digest: snapshot.digest(),
            non_exportable: true,
        };
        let lists = [v("batch_root_crl"), v("batch_issuer_crl")];
        let mut context = batch_context(&snapshot, &qualification, &lists);
        context.binding.purpose = Purpose::Enrollment {
            account: first.user.as_u128().try_into()?,
            session: 2.try_into()?,
        };
        let object = packed_with_chain(
            &["batch_plain", "batch_ca", "batch_root"],
            false,
            v("batch_sig"),
        );
        let factor = first
            .register_webauthn(
                &context,
                v("example.org_create"),
                &object,
                Conveyance::Direct,
                None,
            )
            .await?;
        let raw = [&sha256_digest(b"example.org")[..], &[5, 0, 0, 0, 1]].concat();
        let signed = assertion("example.org", &raw, v("ed_get"));
        for (issuer, accepted) in [
            ("batch_serial_revoked", false),
            ("batch_elapsed_crl", false),
            ("batch_late_crl", true),
        ] {
            let lists = [v("batch_root_crl"), v(issuer)];
            let mut current = batch_context(&snapshot, &qualification, &lists);
            current.binding.purpose = Purpose::DiscoverableSignIn;
            current.now = NOW + 2 * 86400;
            let checked = peer.assert_webauthn(&current, &signed, Some(&handle)).await;
            if accepted {
                assert_eq!(checked?.0, factor)
            } else {
                assert!(matches!(checked, Err(FactorError::Invalid)))
            }
        }
        let bad_crls = [v("batch_root_crl"), v("batch_serial_revoked")];
        let mut revoked = batch_context(&snapshot, &qualification, &bad_crls);
        revoked.binding.purpose = Purpose::DiscoverableSignIn;
        revoked.now = NOW + 2 * 86400;
        assert!(matches!(
            peer.assert_webauthn(&revoked, &signed, Some(&handle)).await,
            Err(FactorError::Invalid)
        ));
        Ok(())
    })
    .await
}

#[test]
fn later_anchor_interval_preserves_historical_hardware_registration() {
    // Trust anchors are supplied by the authenticated metadata inventory.
    // Their self-signature is not a path signature. Keep subject and SPKI
    // unchanged and vary only the validity coordinate under test.
    let original = v("batch_root");
    let mut later = original.to_vec();
    let old = b"261102000000Z";
    let start = later.windows(old.len()).position(|w| w == old).unwrap();
    later[start..start + old.len()].copy_from_slice(b"270102000000Z");
    assert!(certificate::anchor_id(original) == certificate::anchor_id(&later));
    let snapshot = batch_snapshot("batch_dedicated");
    let usage = certificate::Usage::Hardware(
        certificate::Packed {
            id: &ID,
            registered_at: NOW,
        },
        &snapshot,
    );
    let chain = [v("batch_plain"), v("batch_ca")];
    let lists = [v("batch_root_crl"), v("batch_late_crl")];
    assert!(certificate::verify(&chain, &[&later], &lists, NOW + 2 * 86400, usage).is_some());
    assert!(certificate::verify(&chain, &[&later], &lists, NOW, usage).is_none());
    // A later representation is trusted only while currently valid. It must
    // not be checked at its notBefore after it has itself expired.
    let expired_at = b"270102120000Z";
    let end = later
        .windows(13)
        .position(|w| w == b"270630000000Z")
        .unwrap();
    let mut expired = later.clone();
    expired[end..end + 13].copy_from_slice(expired_at);
    assert!(certificate::anchor_id(original) == certificate::anchor_id(&expired));
    assert!(certificate::verify(&chain, &[&expired], &lists, NOW + 2 * 86400, usage).is_none());
    // A representation valid at registration keeps its historical-time rule.
    let mut historical = original.to_vec();
    historical[end..end + 13].copy_from_slice(expired_at);
    assert!(certificate::verify(&chain, &[&historical], &lists, NOW + 2 * 86400, usage).is_some());
}
