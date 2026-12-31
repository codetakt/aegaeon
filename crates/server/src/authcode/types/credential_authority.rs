//! Storage contract shared by codes, refresh tokens and issuer access-token metadata.
use crate::{local_credentials::LocalCredentialAuthority, offline_consent::Dependency};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(super) struct CredentialAuthority {
    pub local_authentication: Option<LocalCredentialAuthority>,
    pub offline_dependency: Option<Box<Dependency>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineV1<L, D> {
    local: L,
    offline_v1: D,
}

pub(super) struct AuthorityRef<'a> {
    pub local: Option<&'a LocalCredentialAuthority>,
    pub offline: Option<&'a Dependency>,
}

impl Serialize for AuthorityRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut fields = serializer.serialize_map(Some(1))?;
        if let Some(dependency) = self.offline {
            // This field is mandatory even in pre-policy readers. Its old type
            // rejects this object for both local and federated subjects.
            fields.serialize_entry(
                "local_authentication",
                &OfflineV1 {
                    local: &self.local,
                    offline_v1: dependency,
                },
            )?;
        } else {
            fields.serialize_entry("local_authentication", &self.local)?;
        }
        fields.end()
    }
}

impl<'de> Deserialize<'de> for CredentialAuthority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Policy(OfflineV1<Option<LocalCredentialAuthority>, Box<Dependency>>),
            Ordinary(Option<LocalCredentialAuthority>),
        }
        #[derive(Deserialize)]
        struct Fields {
            #[serde(deserialize_with = "Stored::deserialize")]
            local_authentication: Stored,
            #[serde(default, deserialize_with = "reject_unversioned")]
            offline_dependency: (),
        }
        fn reject_unversioned<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
            Err(serde::de::Error::custom(
                "unsupported offline credential representation",
            ))
        }
        let Fields {
            local_authentication,
            offline_dependency: (),
        } = Fields::deserialize(deserializer)?;
        Ok(match local_authentication {
            Stored::Policy(bound) => {
                match &bound.offline_v1.origin {
                    crate::offline_consent::Origin::Local(dep_local) => {
                        if bound.local.as_ref() != Some(dep_local.as_ref()) {
                            return Err(serde::de::Error::custom(
                                "offline credential origin mismatch",
                            ));
                        }
                    }
                    crate::offline_consent::Origin::LegacyUnboundLocal => {
                        if bound.local.is_none() {
                            return Err(serde::de::Error::custom(
                                "offline credential origin mismatch",
                            ));
                        }
                    }
                    crate::offline_consent::Origin::Upstream(_) => {
                        if bound.local.is_some() {
                            return Err(serde::de::Error::custom(
                                "offline credential origin mismatch",
                            ));
                        }
                    }
                }
                Self {
                    local_authentication: bound.local,
                    offline_dependency: Some(bound.offline_v1),
                }
            }
            Stored::Ordinary(local_authentication) => Self {
                local_authentication,
                offline_dependency: None,
            },
        })
    }
}

// Keep the public Rust fields and the ordinary record's field order. Redis compares
// retained JSON bytes during rotation. The storage-only pair has a distinct wire
// shape for policy credentials and must be decoded together.
macro_rules! credential_record {
    (
        $(#[doc = $record_doc:literal])*
        pub struct $name:ident {
            $(
                $(#[doc = $field_doc:literal])*
                $(#[serde($($attr:tt)*)])*
                $field_visibility:vis $field:ident: $ty:ty
            ),* $(,)?
        }
    ) => {
        $(#[doc = $record_doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            /// Local credential which established the subject, when applicable.
            pub local_authentication: Option<$crate::local_credentials::LocalCredentialAuthority>,
            /// Private issuer authority retained by managed offline credentials.
            pub offline_dependency: Option<Box<$crate::offline_consent::Dependency>>,
            $($(#[doc = $field_doc])* $field_visibility $field: $ty),*
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                #[derive(serde::Serialize)]
                struct Record<'a> {
                    #[serde(flatten)]
                    authority: super::credential_authority::AuthorityRef<'a>,
                    $($(#[serde($($attr)*)])* $field: &'a $ty),*
                }
                Record {
                    authority: super::credential_authority::AuthorityRef {
                        local: self.local_authentication.as_ref(),
                        offline: self.offline_dependency.as_deref(),
                    },
                    $($field: &self.$field),*
                }.serialize(serializer)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                struct Record {
                    #[serde(flatten)]
                    authority: super::credential_authority::CredentialAuthority,
                    $($(#[serde($($attr)*)])* $field: $ty),*
                }
                let record = Record::deserialize(deserializer)?;
                Ok(Self {
                    local_authentication: record.authority.local_authentication,
                    offline_dependency: record.authority.offline_dependency,
                    $($field: record.$field),*
                })
            }
        }
    }
}
pub(super) use credential_record;

#[cfg(test)]
mod tests {
    use super::{AuthorityRef, CredentialAuthority};

    #[test]
    fn ordinary_authority_keeps_its_wire_shape_and_requires_the_historical_field() {
        let ordinary = AuthorityRef {
            local: None,
            offline: None,
        };
        let wire = serde_json::to_string(&ordinary).unwrap();
        assert_eq!(wire, r#"{"local_authentication":null}"#);
        let parsed: CredentialAuthority = serde_json::from_str(&wire).unwrap();
        assert!(parsed.local_authentication.is_none() && parsed.offline_dependency.is_none());
        for invalid in [
            "{}",
            r#"{"local_authentication":null,"offline_dependency":null}"#,
            r#"{"local_authentication":{"offline_v2":{}}}"#,
        ] {
            assert!(serde_json::from_str::<CredentialAuthority>(invalid).is_err());
        }
    }
}
