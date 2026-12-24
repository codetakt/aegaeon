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
    client_data::parse(input, binding(), &[0; 32]).is_some()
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
        client_data::parse(good.as_bytes(), binding(), &[0; 32])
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
    assert!(client_data::parse(CLIENT.as_bytes(), binding(), &[1; 32]).is_none());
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
    for bytes in [
        &b"\xa1eappid\xf5"[..],
        b"\xa1lappidExclude\xf5",
        b"\xa1ax\x01",
        b"\xbf\xff",
        b"\xa0\x00",
    ] {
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
