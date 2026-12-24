use super::{
    attestation,
    auth_data::{self, Ceremony, Error},
    challenge::{Binding, Purpose},
    client_data, cose, mds, LocalAuthError,
};

fn binding() -> Binding<'static> {
    Binding {
        rp_id: "example.org",
        origin: "https://example.org",
        purpose: Purpose::DiscoverableSignIn,
    }
}

const CLIENT: &str = r#"{"type":"webauthn.get","origin":"https://example.org","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","crossOrigin":false}"#;

fn accepts(input: &[u8]) -> bool {
    client_data::parse(input)
        .and_then(|doc| doc.verify(binding(), &[0; 32]))
        .is_some()
}

#[test]
fn client_data_exact_decoded_members_and_original_message() {
    let good = CLIENT
        .replace("type", r#"ty\u0070e"#)
        .replace("https://", r#"https:\/\/"#)
        .replace(
            "false}",
            r#"false,"other":[1,-1.2E-3,{"🙂":"\uD83D\uDE42"},true,false,null]}"#,
        );
    assert_eq!(
        client_data::parse(good.as_bytes())
            .unwrap()
            .verify(binding(), &[0; 32])
            .unwrap()
            .raw(),
        good.as_bytes()
    );
    assert!(accepts(
        CLIENT.replace(r#","crossOrigin":false"#, "").as_bytes()
    ));
    for extra in [
        r#""orig\u0069n":"https://example.org""#,
        r#""type":"webauthn.get""#,
        r#""x":{"a":1,"\u0061":2}"#,
        r#""topOrigin":null"#,
        r#""x":[[[[]]]]"#,
        r#""x":"\uD800""#,
        r#""x":"\uDC00""#,
        r#""x":"\uD800\u0041""#,
        r#""x":"\q""#,
        r#""x":0."#,
        r#""x":1e+"#,
        r#""x":01"#,
        r#""x":NaN"#,
        r#""x":[true,]"#,
        r#""x":/*a*/1"#,
        "",
    ] {
        assert!(
            !accepts(CLIENT.replace('}', &format!(",{extra}}}")).as_bytes()),
            "{extra}"
        );
    }
    for (old, new) in [
        ("false", "true"),
        ("false", "0"),
        ("false", "\"false\""),
        ("get", "create"),
        ("https", "http"),
        (".org", ".org:443"),
        ("example", "Example"),
        (".org", ".org.evil"),
        (".org", ".org/"),
        ("AAAA", "AA=A"),
        ("AAAA", "AAA/"),
        ("AAAA", "AAA+"),
        ("AAAA", "AAA"),
        ("AAAA", "AAAAA"),
        ("AAA\"", "AAB\""),
        ("AAA\"", "AAE\""),
        ("}", "}x"),
    ] {
        assert!(!accepts(CLIENT.replace(old, new).as_bytes()), "{new}");
    }
    for b in [0, 31, 0x80, 0xfe] {
        let mut input = CLIENT.as_bytes().to_vec();
        input[3] = b;
        assert!(!accepts(&input));
    }
    let mut padded = CLIENT.as_bytes().to_vec();
    padded.resize(client_data::MAX_BYTES, b' ');
    assert!(accepts(&padded));
    padded.push(b' ');
    assert!(!accepts(&padded));
    for (n, ok) in [(58, true), (59, false)] {
        let values = vec!["1"; n].join(",");
        let raw = CLIENT.replace('}', &format!(",\"x\":[{values}]}}"));
        assert_eq!(accepts(raw.as_bytes()), ok);
    }
    assert!(!accepts(CLIENT.replace("AAAA", "AAA=").as_bytes()));
    assert!(client_data::parse(CLIENT.as_bytes())
        .unwrap()
        .verify(binding(), &[1; 32])
        .is_none());
}

#[test]
fn client_structure_does_not_establish_the_ceremony_binding() {
    let raw = br#"{"\uD800\uDC00":[1,{}]}"#;
    for n in 0..=raw.len() {
        let doc = client_data::parse(&raw[..n]).unwrap();
        assert_eq!(doc.check_structure(), n == raw.len());
    }
    assert!(!accepts(raw));
    let duplicate = CLIENT.replace('}', r#","ty\u0070e":"webauthn.get"}"#);
    assert!(client_data::parse(duplicate.as_bytes())
        .unwrap()
        .check_structure());
    assert!(!accepts(duplicate.as_bytes()));
    assert!(client_data::parse(&[b' '; client_data::MAX_BYTES + 1]).is_none());
}

#[test]
fn client_data_nested_limits_and_scalar_boundaries() {
    for extra in [
        r#"[null,[],{},{"type":null},{"type":"other"}]"#,
        r#"{"x":{"x":{"x":true}}}"#,
        r#"{"a":0,"A":-0,"b":1.25,"c":0.1e-9,"d":-1E+3}"#,
        r#"["\b\f\n\r\t\\\/\"","\u0000","\ud800\udc00","\udbff\udfff"]"#,
    ] {
        assert!(
            accepts(CLIENT.replace('}', &format!(",\"x\":{extra}}}")).as_bytes()),
            "{extra}"
        );
    }
    for extra in [
        r#"{"🙂":1,"\uD83D\uDE42":2}"#,
        r#"{"k":[],"k":{}}"#,
        r#"[{"a":1,}]"#,
        r#"[[[{}]]]"#,
        r#""\uD800\uDD0""#,
        "-",
        "-.1",
        "0.e1",
        "2e",
        "1E--3",
        "2e- ",
        "2.3.4",
        "false0",
        "nulltrue",
        &"true"[..3],
        "[1}",
        "{]",
        "[,1]",
    ] {
        assert!(
            !accepts(CLIENT.replace('}', &format!(",\"x\":{extra}}}")).as_bytes()),
            "{extra}"
        );
    }
    let mut raw = CLIENT.replace('}', r#","x":"?"}"#).into_bytes();
    let i = raw.iter().position(|&b| b == b'?').unwrap();
    raw[i] = 0xff;
    assert!(!accepts(&raw));
}

fn ed() -> Vec<u8> {
    let mut bytes = vec![0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32];
    bytes.extend([1; 32]);
    bytes
}
fn create(n: u16) -> Vec<u8> {
    let mut raw = vec![0; 32];
    raw.push(0x45);
    raw.extend([0; 20]);
    raw.extend(n.to_be_bytes());
    raw.extend(vec![3; usize::from(n)]);
    raw.extend(ed());
    raw
}

#[test]
fn exact_key_shape_and_algorithm_allowlist() {
    let mut key = ed();
    assert_eq!(cose::parse(&key).unwrap().verification_key(), vec![1; 32]);
    for (offset, value) in [
        (0, 0xbf),
        (0, 0xc1),
        (0, 0xa5),
        (1, 3),
        (2, 2),
        (3, 1),
        (4, 0x28),
        (4, 0x32),
        (4, 0x26),
        (6, 1),
        (7, 0x23),
        (8, 0x5f),
        (9, 31),
    ] {
        let mut bad = key.clone();
        bad[offset] = value;
        assert!(cose::parse(&bad).is_none());
    }
    let mut alias = key.clone();
    alias.splice(4..5, [0x38, 50]);
    assert!(cose::parse(&alias).is_none());
    let mut long = key.clone();
    long.splice(4..5, [0x38, 7]);
    assert!(cose::parse(&long).is_none());
    key.extend([0x23, 0x41, 0]);
    assert!(cose::parse(&key).is_none());
    key[0] = 0xa5;
    assert!(cose::parse(&key).is_none());
}

#[test]
fn flags_lengths_extensions_and_counters() {
    let registration = |raw: &[u8]| auth_data::parse(raw, &[0; 32], true, Ceremony::Create).is_ok();
    assert!(!registration(&create(0)));
    assert!(!registration(&create(1024)));
    let mut raw = create(1023);
    assert!(registration(&raw));
    for n in 0..raw.len() {
        assert!(!registration(&raw[..n]));
    }
    raw[32] |= 0x80;
    assert!(!registration(&raw));
    raw.push(0xa0);
    assert!(registration(&raw));
    raw[33..37].fill(255);
    assert!(!registration(&raw));
    let get = Ceremony::Get {
        stored: 1,
        eligible: false,
    };
    let parse = |input: &[u8]| auth_data::parse(input, &[0; 32], true, get).map(|d| d.counter);
    let mut data = vec![0; 37];
    data[32] = 5;
    assert_eq!(
        parse(&data),
        Err(Error::Policy(LocalAuthError::CounterDidNotAdvance))
    );
    data[36] = 2;
    assert_eq!(parse(&data), Ok(2));
    for flags in [0, 1, 4, 13, 21, 69, 133] {
        data[32] = flags;
        assert!(parse(&data).is_err());
    }
    data[32] = 133;
    let mut enrollment = create(1023);
    enrollment[32] |= 0x80;
    for value in 1..=3 {
        let ext = [&b"\xa1\x6bcredProtect"[..], &[value]].concat();
        assert!(registration(&[&enrollment[..], &ext].concat()));
        assert_eq!(parse(&[&data[..], &ext].concat()), Ok(2));
        let mut no_ed = data.clone();
        no_ed[32] &= !0x80;
        assert!(parse(&[&no_ed[..], &ext].concat()).is_err());
    }
    for bytes in [
        &b"\xa1eappid\xf5"[..],
        b"\xa1lappidExclude\xf5",
        b"\xa1ax\x01",
        b"\xa1\x6bcredProtect",
        b"\xa1\x6bcredProtect\x00",
        b"\xa1\x6bcredProtect\x04",
        b"\xa1\x6bcredProtect\xf5",
        b"\xa1\x6bcredProtect\x18\x02",
        b"\xa1\x6bcredProtect\x02\x00",
        b"\xa1\x78\x0bcredProtect\x01",
        b"\xa2\x6bcredProtect\x01\x6bcredProtect\x02",
        b"\xbf\xff",
        b"\xa0\x00",
    ] {
        assert!(!registration(&[&enrollment[..], bytes].concat()));
        assert!(parse(&[&data[..], bytes].concat()).is_err());
    }
    data.push(0xa0);
    assert_eq!(parse(&data), Ok(2));
    data[0] = 1;
    assert!(parse(&data).is_err());
}

#[test]
fn canonical_envelopes_reject_ambiguity_and_legacy_formats() {
    let auth = create(1);
    let check = |prefix: &[u8]| {
        let raw = [prefix, &b"hauthData\x58"[..], &[auth.len() as u8], &auth].concat();
        attestation::parse(&raw, &[0; 32], true).is_some()
    };
    assert!(check(b"\xa3cfmtdnonegattStmt\xa0"));
    assert!(check(b"\xa3cfmtfpackedgattStmt\xa2calg\x27csigAX"));
    for prefix in [
        &b"\xa3cfmtdnonegattStmt\xbf\xff"[..],
        b"\xa3cfmtdnonegattStmt\xa1ax\x00",
        b"\xa3cfmthfido-u2fgattStmt\xa0",
        b"\xa3cfmtctpmgattStmt\xa0",
        b"\xa3cfmtfpackedgattStmt\xa2calg\x26csigAX",
        b"\xa3cfmtfpackedgattStmt\xa2calg\x27csig\x40",
        b"\xa3cfmtfpackedgattStmt\xa2calg\x27csigX\x01X",
        b"\xa3cfmtfpackedgattStmt\xa2calg\x27calg\x27",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXjecdaaKeyIdAX",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXcx5c\x80",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXcx5c\x81\x40",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXcx5c\x87AXAXAXAXAXAXAX",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXcx5c\x9fAX\xff",
        b"\xa3cfmtfpackedgattStmt\xa3calg\x27csigAXcx5c\x81\x59\x00\x01X",
    ] {
        assert!(!check(prefix));
    }
}

#[test]
fn metadata_times_are_checked_as_utc_days() {
    for (date, sec) in [
        ("1970-01-01", 0),
        ("1969-12-31", -86400),
        ("2000-02-29", 951782400),
        ("2027-01-01", 1798761600),
    ] {
        assert_eq!(mds::midnight(date), Some(sec));
        for offset in [-1, 0, 1] {
            assert_eq!(mds::current(2, 1, sec, sec + offset), offset < 0);
        }
    }
    for bad in [
        "2023-02-29",
        "1900-02-29",
        "2024-02-30",
        "0000-01-01",
        "2024-00-01",
        "2024-04-31",
        "2024-01-00",
        "2024-1-10",
        "2024-01-01Z",
        "2024+01-01",
    ] {
        assert!(mds::midnight(bad).is_none());
    }
}

#[test]
fn attestation_members_accept_every_order_without_losing_unique_keys() {
    let auth = create(1);
    let data = [&b"hauthData\x58"[..], &[auth.len() as u8], &auth].concat();
    let parse = |bytes: &[u8]| attestation::parse(bytes, &[0; 32], true).is_some();
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let members = [&b"calg\x27"[..], b"csigAX", b"cx5c\x81AY"];
    for [i, j, k] in orders {
        let stmt = [&b"gattStmt\xa3"[..], members[i], members[j], members[k]].concat();
        let envelope = [&b"cfmtfpacked"[..], &stmt, &data];
        for [x, y, z] in orders {
            let raw = [&b"\xa3"[..], envelope[x], envelope[y], envelope[z]].concat();
            let object = attestation::parse(&raw, &[0; 32], true).unwrap();
            assert_eq!(object.data.raw, auth);
            let attestation::Statement::Full {
                chain,
                signature,
                algorithm,
            } = object.statement
            else {
                panic!("expected certificate-backed statement");
            };
            assert_eq!(signature, b"X");
            assert_eq!(chain.certificates(), &[&b"Y"[..]]);
            assert_eq!(algorithm, cose::Algorithm::Ed25519);
        }
    }
    let envelope = |prefix: &[u8], suffix: &[u8]| [prefix, &data, suffix].concat();
    assert!(parse(&envelope(b"\xa3gattStmt\xa0", b"cfmtdnone")));
    assert!(parse(&envelope(
        b"\xa3cfmtfpacked",
        b"gattStmt\xa2csigAXcalg\x27"
    )));
    for raw in [
        envelope(b"\xa3gattStmt\xa2csigAXcalg\x27", b"cfmtdnone"),
        envelope(b"\xa3gattStmt\xa0", b"cfmtfpacked"),
        envelope(b"\xa3gattStmt\xa0", b"gattStmt\xa0"),
        envelope(b"\xa3cfmtdnone", b"cfmtdnone"),
        envelope(b"\xa3cfmtdnone", &data),
        envelope(b"\xa2cfmtdnone", b""),
        envelope(b"\xa3gattStmt\xa2csigAXcsigAX", b"cfmtfpacked"),
        envelope(b"\xa3gattStmt\xa2cx5c\x81AXcalg\x27", b"cfmtfpacked"),
        envelope(
            b"\xa3gattStmt\xa3cx5c\x81AXcalg\x27cx5c\x81AX",
            b"cfmtfpacked",
        ),
        envelope(b"\xa3gattStmt\xa2calg\x27", b"cfmtfpacked"),
        envelope(b"\xa3gattStmt\xa0", b"cfmtdnone\x00"),
        envelope(b"\xa3gattStmt\xa0", b"eotherdnone"),
        envelope(b"\xa3gattStmt\xa0", b"\x78\x03fmtdnone"),
        envelope(b"\xa3gattStmt\xa0", b"cfmt\xc0dnone"),
    ] {
        assert!(!parse(&raw), "{raw:?}");
    }
}
