//! Environment presentation settings for hosted end-user pages.
//!
//! The settings come from the active runtime configuration document and are
//! validated before use. An Environment without them shows the built-in
//! Aegaeon identity in English.

use super::colors::{BrandColors, ContrastFailure};
use super::locale::Locale;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum HeadingTypeface {
    #[default]
    Sans,
    Serif,
}

#[derive(Debug)]
pub(crate) enum PresentationError {
    Field(&'static str),
    Contrast {
        pairs: Vec<ContrastFailure>,
        primary_actions: serde_json::Value,
        picker_options: serde_json::Value,
        secondary_actions: serde_json::Value,
    },
}

impl PresentationError {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::Field(message) => message,
            Self::Contrast { .. } => "presentation.colors does not meet the required contrast",
        }
    }

    pub(crate) fn details(&self) -> Option<serde_json::Value> {
        match self {
            Self::Field(_) => None,
            Self::Contrast {
                pairs,
                primary_actions,
                picker_options,
                secondary_actions,
            } => Some(serde_json::json!({
                "field": "presentation.colors",
                "pairs": pairs,
                "primaryActions": primary_actions,
                "pickerOptions": picker_options,
                "secondaryActions": secondary_actions,
            })),
        }
    }
}

/// Longest accepted service name, in Unicode scalar values.
pub(crate) const MAX_SERVICE_NAME_CHARS: usize = 64;

/// Validated presentation settings held in memory by each replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresentationSettings {
    service_name: Option<String>,
    default_locale: Locale,
    pub(super) theme_style: String,
    pub(super) hide_provider_attribution: bool,
    pub(super) links: Option<super::FooterLinks>,
}

impl Default for PresentationSettings {
    fn default() -> Self {
        Self {
            service_name: None,
            default_locale: Locale::En,
            theme_style: String::new(),
            links: None,
            hide_provider_attribution: false,
        }
    }
}

impl PresentationSettings {
    /// Validate the document's `presentation.serviceName` and
    /// `presentation.defaultLocale` values. Absent values use the defaults.
    ///
    /// # Errors
    ///
    /// Returns a message naming the invalid field.
    pub(crate) fn new(
        service_name: Option<&str>,
        default_locale: Option<&str>,
    ) -> Result<Self, &'static str> {
        if let Some(name) = service_name {
            if name.chars().count() > MAX_SERVICE_NAME_CHARS
                || !crate::util::is_visible_nfc_text(name)
            {
                return Err("presentation.serviceName must be NFC text of 1 to 64 visible characters without surrounding whitespace or control characters");
            }
        }
        let default_locale = match default_locale {
            None => Locale::En,
            Some(tag) => Locale::SUPPORTED
                .into_iter()
                .find(|locale| locale.tag() == tag)
                .ok_or("presentation.defaultLocale must be a supported UI locale")?,
        };
        Ok(Self {
            service_name: service_name.map(str::to_owned),
            default_locale,
            theme_style: String::new(),
            links: None,
            hide_provider_attribution: false,
        })
    }

    pub(crate) fn with_theme(
        mut self,
        colors: Option<&BrandColors>,
        typeface: HeadingTypeface,
    ) -> Result<Self, PresentationError> {
        if let Some(palette) = colors {
            self.theme_style =
                palette
                    .stylesheet()
                    .map_err(|pairs| PresentationError::Contrast {
                        pairs,
                        primary_actions: palette.primary_action_preview(),
                        picker_options: palette.picker_preview(),
                        secondary_actions: palette.secondary_action_preview(),
                    })?;
        }
        if matches!(typeface, HeadingTypeface::Serif) {
            self.theme_style.push_str(
                r#":root{--heading-font:"Hiragino Mincho ProN","Yu Mincho","Noto Serif JP",serif}"#,
            );
        }
        Ok(self)
    }

    pub(crate) fn with_footer(
        mut self,
        links: Option<&super::FooterLinks>,
        hide_provider_attribution: bool,
    ) -> Result<Self, PresentationError> {
        if let Some(links) = links {
            links.validate().map_err(PresentationError::Field)?;
        }
        self.links = links.cloned();
        self.hide_provider_attribution = hide_provider_attribution;
        Ok(self)
    }

    /// The operator's service name, if configured. It is plain text.
    pub(crate) fn service_name(&self) -> Option<&str> {
        self.service_name.as_deref()
    }

    pub(crate) const fn default_locale(&self) -> Locale {
        self.default_locale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_settings_use_the_built_in_identity_and_english() {
        let settings = PresentationSettings::new(None, None).unwrap();
        assert_eq!(settings, PresentationSettings::default());
        assert_eq!(settings.service_name(), None);
        assert_eq!(settings.default_locale(), Locale::En);
    }

    #[test]
    fn accepts_a_named_japanese_deployment() {
        let settings = PresentationSettings::new(Some("サンプル学園 ID"), Some("ja")).unwrap();
        assert_eq!(settings.service_name(), Some("サンプル学園 ID"));
        assert_eq!(settings.default_locale(), Locale::Ja);
        let limit = "名".repeat(MAX_SERVICE_NAME_CHARS);
        assert!(PresentationSettings::new(Some(&limit), None).is_ok());
    }

    #[test]
    fn rejects_unsupported_default_locales() {
        for tag in ["", "fr", "ja-JP", "JA", "en-US", "*"] {
            assert!(PresentationSettings::new(None, Some(tag)).is_err(), "{tag}");
        }
    }

    #[test]
    fn rejects_empty_padded_oversized_and_control_names() {
        let oversized = "a".repeat(MAX_SERVICE_NAME_CHARS + 1);
        for name in [
            "",
            " ",
            " Example",
            "Example ",
            "Ex\tample",
            "Ex\nample",
            "Ex\u{7f}ample",
            "Example\u{202E}moc.evil",
            "Exa\u{200B}mple",
            "\u{FEFF}Example",
            "\u{3164}",
            "Cafe\u{301}",
            oversized.as_str(),
        ] {
            assert!(
                PresentationSettings::new(Some(name), None).is_err(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn markup_is_ordinary_text() {
        let settings = PresentationSettings::new(Some("<b>Example & Co</b>"), None).unwrap();
        assert_eq!(settings.service_name(), Some("<b>Example & Co</b>"));
    }
}
