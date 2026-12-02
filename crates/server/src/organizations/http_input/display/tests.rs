use super::*;

#[test]
fn display_name_requires_an_object_with_an_explicit_name() {
    let clear = decode_name(br#"  {"displayName":null,"reason":"clear"}  "#).unwrap();
    assert!(clear.display_name.is_none());
    assert_eq!(clear.reason, "clear");
    let set = decode_name(r#"{"reason":"set","displayName":"学校"}"#.as_bytes()).unwrap();
    assert_eq!(set.display_name.as_deref(), Some("学校"));
    for body in [
        r#"[null,"clear"]"#,
        r#"{"reason":"clear"}"#,
        r#"{"displayName":null,"reason":"clear","extra":1}"#,
        r#"{"displayName":null,"reason":"a","re\u0061son":"b"}"#,
        r#"{"displayName":null,"reason":"clear"} {}"#,
    ] {
        assert_eq!(
            decode_name(body.as_bytes()).err(),
            Some(InputError::Invalid)
        );
    }
}

#[test]
fn role_display_requires_unique_keys_and_a_bounded_role_map() {
    let mut labels: BTreeMap<_, _> = (0..crate::organizations::MAX_ROLES)
        .map(|i| (format!("role{i}"), Some(format!("Label {i}"))))
        .collect();
    labels.insert("role0".to_owned(), None);
    let encode = |labels: &BTreeMap<String, Option<String>>| {
        serde_json::to_vec(&serde_json::json!({"labels": labels, "reason":"set roles"})).unwrap()
    };
    assert_eq!(decode_roles(&encode(&labels)).unwrap().labels, labels);
    labels.insert("one_more".into(), None);
    assert_eq!(
        decode_roles(&encode(&labels)).err(),
        Some(InputError::Invalid)
    );
    for body in [
        r#"[{},"reason"]"#,
        r#"{"labels":{"a":"A","\u0061":null},"reason":"clear"}"#,
        r#"{"labels":{},"labels":{},"reason":"clear"}"#,
        r#"{"labels":{"a":{}},"reason":"clear"}"#,
        r#"{"labels":[],"reason":"clear"}"#,
        r#"{"labels":{},"reason":"clear"} false"#,
    ] {
        assert_eq!(
            decode_roles(body.as_bytes()).err(),
            Some(InputError::Invalid)
        );
    }
}

#[test]
fn display_body_limit_includes_trailing_whitespace() {
    let mut body = br#"{"labels":{},"reason":"clear"}"#.to_vec();
    body.resize(MAX_BODY_BYTES, b' ');
    assert!(decode_roles(&body).is_ok());
    body.push(b' ');
    assert_eq!(decode_roles(&body).err(), Some(InputError::TooLarge));
    assert_eq!(decode_name(&body).err(), Some(InputError::TooLarge));
}
