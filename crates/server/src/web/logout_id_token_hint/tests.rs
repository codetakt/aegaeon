use super::client_id_from_id_token_hint;
use serde_json::json;

#[test]
fn logout_hint_selects_an_unambiguous_audience() -> Result<(), String> {
    let mut claims = crate::oidc::IdTokenBuilder::try_new(
        "https://issuer.example".into(),
        "subject".into(),
        "client".into(),
    )
    .map_err(|err| err.to_string())?
    .build()
    .claims;
    for (aud, azp, expected) in [
        (json!("client"), None, Some("client")),
        (json!("client"), Some("client"), Some("client")),
        (json!(["client"]), None, Some("client")),
        (json!(["client"]), Some("client"), Some("client")),
        (json!(["other", "client"]), Some("client"), Some("client")),
        (json!(["client", "other"]), Some("other"), Some("other")),
        (json!("client"), Some("other"), None),
        (json!(["client"]), Some("other"), None),
        (json!(["other", "client"]), None, None),
        (json!(["other", "client"]), Some("missing"), None),
        (json!(["other", "client"]), Some(""), None),
        (json!([]), None, None),
        (json!([]), Some("client"), None),
        (json!(" "), None, None),
    ] {
        claims.aud = serde_json::from_value(aud.clone()).map_err(|err| err.to_string())?;
        claims.azp = azp.map(str::to_owned);
        let result = client_id_from_id_token_hint(&claims);
        assert_eq!(result.as_deref().ok(), expected, "aud={aud} azp={azp:?}");
    }
    Ok(())
}
