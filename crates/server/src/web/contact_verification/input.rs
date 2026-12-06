use super::*;
use axum::body::to_bytes;
use zeroize::Zeroizing;

pub(super) fn cookie(headers: &HeaderMap, name: &str) -> Result<Option<String>, ContactError> {
    let header = crate::util::single_header_str(headers, "cookie").map_err(|_| invalid())?;
    let mut found = None;
    for part in header
        .unwrap_or("")
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (key, value) = part.split_once('=').ok_or_else(invalid)?;
        if key.trim() == name {
            if found.is_some() || value.is_empty() || value.trim() != value {
                return Err(invalid());
            }
            found = Some(value.to_owned());
        }
    }
    Ok(found)
}

pub(super) fn same_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ContactError> {
    let origin = crate::util::single_header_str(headers, "origin").map_err(|_| invalid())?;
    let expected = url::Url::parse(&state.issuer)
        .map_err(|_| unavailable())?
        .origin()
        .ascii_serialization();
    if origin != Some(expected.as_str()) {
        return Err(invalid());
    }
    Ok(())
}

fn operation(value: &str) -> Result<Uuid, ContactError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == value)
        .ok_or_else(invalid)
}

pub(super) fn query_operation(uri: &Uri, action: Action) -> Result<Option<Uuid>, ContactError> {
    let query = uri.query().unwrap_or("");
    if query.is_empty() {
        return Ok((action == Action::Begin).then(Uuid::new_v4));
    }
    if query.len() > 64 || action == Action::Begin {
        return Err(invalid());
    }
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query).map_err(|_| invalid())?;
    match pairs.as_slice() {
        [(key, value)] if key == "operation" => Ok(Some(operation(value)?)),
        _ => Err(invalid()),
    }
}

pub(super) struct Submission {
    pub operation: Uuid,
    pub password: Zeroizing<String>,
    pub proof: Zeroizing<String>,
    pub address: String,
    pub csrf: String,
}

pub(super) async fn submission(
    request: Request<Body>,
    action: Action,
) -> Result<Submission, ContactError> {
    let body = Zeroizing::new(
        to_bytes(request.into_body(), 8192)
            .await
            .map_err(|_| invalid())?
            .to_vec(),
    );
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_bytes(&body).map_err(|_| invalid())?;
    let allowed = match action {
        Action::Begin => &["operation", "password", "csrf_token", "address"][..],
        Action::Verify => &["operation", "password", "csrf_token", "proof"][..],
        Action::Status => &["operation", "password", "csrf_token"][..],
    };
    if pairs.len() != allowed.len() {
        return Err(invalid());
    }
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in pairs {
        if !allowed.contains(&key.as_str()) || fields.insert(key, value).is_some() {
            return Err(invalid());
        }
    }
    let operation = operation(&fields.remove("operation").ok_or_else(invalid)?)?;
    let password = Zeroizing::new(fields.remove("password").ok_or_else(invalid)?);
    let csrf = fields.remove("csrf_token").ok_or_else(invalid)?;
    if password.is_empty()
        || password.len() > crate::local_credentials::MAX_PASSWORD_BYTES
        || csrf.len() != 43
    {
        return Err(invalid());
    }
    let address = if action == Action::Begin {
        fields.remove("address").ok_or_else(invalid)?
    } else {
        String::new()
    };
    let proof = Zeroizing::new(if action == Action::Verify {
        fields.remove("proof").ok_or_else(invalid)?
    } else {
        String::new()
    });
    if (action == Action::Verify && proof.len() != 43)
        || (action == Action::Begin
            && crate::contact_primitives::delivery_address(&address).is_err())
    {
        return Err(invalid());
    }
    Ok(Submission {
        operation,
        password,
        proof,
        address,
        csrf,
    })
}
