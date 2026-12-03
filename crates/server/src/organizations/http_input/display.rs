use super::*;
use crate::organizations::operators::mutations::display::Target;
use serde::de::{Error as _, MapAccess, Visitor};
use std::collections::BTreeMap;
use std::fmt;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub(crate) struct SetOrganizationDisplayName {
    // Omitting the property is invalid; explicit null clears an existing name.
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub display_name: Option<String>,
    pub reason: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub(crate) struct PatchRoleDisplay {
    #[serde(deserialize_with = "bounded_role_labels")]
    pub labels: BTreeMap<String, Option<String>>,
    pub reason: String,
}

pub(crate) fn decode_name(body: &[u8]) -> Result<SetOrganizationDisplayName, InputError> {
    decode_object(body)
}

pub(crate) fn decode_roles(body: &[u8]) -> Result<PatchRoleDisplay, InputError> {
    decode_object(body)
}

fn decode_object<T: DeserializeOwned>(body: &[u8]) -> Result<T, InputError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(InputError::TooLarge);
    }
    // Serde also accepts positional arrays for named structs. These endpoints require objects.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(InputError::Invalid);
    }
    let mut input = serde_json::Deserializer::from_slice(body);
    let value = T::deserialize(&mut input).map_err(|_| InputError::Invalid)?;
    input.end().map_err(|_| InputError::Invalid)?;
    Ok(value)
}

fn bounded_role_labels<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct RoleLabels;

    impl<'de> Visitor<'de> for RoleLabels {
        type Value = BTreeMap<String, Option<String>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "an object with up to {} distinct role keys",
                crate::organizations::MAX_ROLES
            )
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut labels = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                if labels.len() >= crate::organizations::MAX_ROLES {
                    return Err(A::Error::custom("too many role labels"));
                }
                let std::collections::btree_map::Entry::Vacant(entry) = labels.entry(key) else {
                    return Err(A::Error::custom("duplicate role key"));
                };
                entry.insert(map.next_value()?);
            }
            Ok(labels)
        }
    }

    deserializer.deserialize_map(RoleLabels)
}

pub(crate) fn expected(
    headers: &HeaderMap,
    target: Target,
    object: Uuid,
) -> Result<i64, InputError> {
    let value = one_header(headers, IF_MATCH.as_str())?.ok_or(InputError::PreconditionRequired)?;
    if value.len() > MAX_PRECONDITION_BYTES {
        return Err(InputError::TooLarge);
    }
    let value = value.trim_matches([' ', '\t']);
    let inner = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or(InputError::Invalid)?;
    let mut fields = inner.split('.');
    if fields.next() != Some(target.tag_prefix()) {
        return Err(InputError::Invalid);
    }
    let id = Uuid::parse_str(fields.next().ok_or(InputError::Invalid)?)
        .map_err(|_| InputError::Invalid)?;
    let revision = fields
        .next()
        .ok_or(InputError::Invalid)?
        .parse()
        .map_err(|_| InputError::Invalid)?;
    let tag = VersionTag::display(id, revision)?;
    if fields.next().is_some() || tag.prefixed(target.tag_prefix()) != value {
        return Err(InputError::Invalid);
    }
    if id != object {
        return Err(InputError::PreconditionFailed);
    }
    Ok(revision)
}

#[cfg(test)]
mod tests;
