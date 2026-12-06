use std::collections::BTreeSet;
use std::sync::LazyLock;

const DEFAULT: &str = "urn:aegaeon:application-authorization";
const INVALID: &str = "invalid application authorization claim name";

pub(crate) struct ClaimNames {
    active: String,
    reserved: BTreeSet<String>,
}

impl ClaimNames {
    fn new(active: Option<String>, retired: Option<String>) -> Result<Self, &'static str> {
        let active = active.unwrap_or_else(|| DEFAULT.to_owned());
        let mut reserved = BTreeSet::from([DEFAULT.to_owned(), active.clone()]);
        if let Some(name) = retired {
            reserved.insert(name);
        }
        for name in &reserved {
            if name == DEFAULT {
                continue;
            }
            if name.len() > aegaeon_attribute_mapping::MAX_IDENTIFIER_BYTES
                || !name.is_ascii()
                || name
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(INVALID);
            }
            let url = url::Url::parse(name).map_err(|_| INVALID)?;
            if url.scheme() != "https"
                || !url.has_host()
                || url.as_str() != name
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(INVALID);
            }
        }
        Ok(Self { active, reserved })
    }

    pub(crate) fn active(&self) -> &str {
        &self.active
    }

    pub(crate) fn reserved(&self) -> &BTreeSet<String> {
        &self.reserved
    }

    pub(crate) fn is_reserved(&self, name: &str) -> bool {
        self.reserved
            .iter()
            .any(|key| key.eq_ignore_ascii_case(name.trim()))
    }
}

fn optional_env(key: &str) -> Result<Option<String>, &'static str> {
    std::env::var_os(key)
        .map(|value| value.into_string().map_err(|_| INVALID))
        .transpose()
}

pub(crate) fn claim_names() -> Result<&'static ClaimNames, &'static str> {
    static CONFIG: LazyLock<Result<ClaimNames, &'static str>> = LazyLock::new(|| {
        ClaimNames::new(
            optional_env("AEGAEON_APPLICATION_AUTHORIZATION_CLAIM")?,
            optional_env("AEGAEON_APPLICATION_AUTHORIZATION_RETIRED_CLAIM")?,
        )
    });
    CONFIG.as_ref().map_err(|err| *err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_and_retired_claims_stay_reserved_during_rollout() -> Result<(), &'static str> {
        let previous = "https://resource.example/claims";
        let next = "https://resource.example/authority";
        let fresh = ClaimNames::new(None, None)?;
        assert_eq!(fresh.active(), DEFAULT);
        let old = ClaimNames::new(Some(previous.into()), None)?;
        assert_eq!(old.active(), previous);
        let migrated = ClaimNames::new(Some(next.into()), Some(previous.into()))?;
        assert_eq!(migrated.active(), next);
        for key in [DEFAULT, previous, next] {
            assert!(migrated.is_reserved(&format!(" {} ", key.to_ascii_uppercase())));
            assert!(aegaeon_attribute_mapping::is_protocol_owned_claim(
                key,
                migrated.reserved()
            ));
        }
        assert!(!migrated.is_reserved("department"));
        Ok(())
    }

    #[test]
    fn invalid_claim_configuration_is_rejected() {
        for key in [
            "",
            "sub",
            "roles",
            "http://resource.example/claims",
            " https://resource.example/claims",
            "https://user@resource.example/claims",
            "https://resource.example/x?q=1",
            "https://resource.example/x#claims",
            &"x".repeat(aegaeon_attribute_mapping::MAX_IDENTIFIER_BYTES + 1),
        ] {
            assert!(ClaimNames::new(Some(key.into()), None).is_err());
            assert!(ClaimNames::new(None, Some(key.into())).is_err());
        }
    }
}
