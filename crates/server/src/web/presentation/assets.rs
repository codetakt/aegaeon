use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct AssetDigest(#[serde(deserialize_with = "deserialize_digest")] String);

fn deserialize_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let hash = String::deserialize(deserializer)?;
    if BrandAssets::valid_digest(&hash) {
        Ok(hash)
    } else {
        Err(serde::de::Error::custom(
            "expected a lowercase SHA-256 digest",
        ))
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BrandAssets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    light_logo: Option<AssetDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dark_logo: Option<AssetDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    favicon: Option<AssetDigest>,
}

impl AssetDigest {
    fn path(&self) -> String {
        format!("/assets/branding/{}.png", self.0)
    }
}

impl BrandAssets {
    pub(crate) fn valid_digest(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    }

    pub(crate) fn digests(&self) -> Vec<String> {
        [&self.light_logo, &self.dark_logo, &self.favicon]
            .into_iter()
            .flatten()
            .map(|digest| digest.0.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub(super) fn icon(&self) -> Option<String> {
        self.favicon.as_ref().map(|digest| {
            format!(
                "<link rel=\"icon\" type=\"image/png\" href=\"{}\">\n",
                digest.path()
            )
        })
    }

    pub(super) fn logo(&self) -> Option<String> {
        let fallback = self.light_logo.as_ref().or(self.dark_logo.as_ref())?;
        let image = format!(
            r#"<img class="brand-mark" alt="" width="32" height="32" src="{}">"#,
            fallback.path()
        );
        match (&self.light_logo, &self.dark_logo) {
            (Some(light), Some(dark)) if light != dark => Some(format!(
                r#"<picture aria-hidden="true"><source media="(prefers-color-scheme: dark)" srcset="{}">{image}</picture>"#,
                dark.path()
            )),
            _ => Some(image),
        }
    }
}
