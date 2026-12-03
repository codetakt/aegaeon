//! Literal service navigation selected by the Environment operator.
use super::{escape, text, Messages};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use url::Url;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FooterLinks {
    #[serde(skip_serializing_if = "Option::is_none")]
    terms: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    privacy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    support: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    home: Option<String>,
}

impl FooterLinks {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        for raw in [&self.terms, &self.privacy, &self.support, &self.home]
            .into_iter()
            .flatten()
        {
            let valid = raw
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                && !raw.contains('\\')
                && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
                && Url::parse(raw).is_ok_and(|u| {
                    u.scheme() == "https"
                        && u.has_host()
                        && u.username().is_empty()
                        && u.password().is_none()
                })
                && raw[8..]
                    .split(['/', '?', '#'])
                    .next()
                    .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'));
            if !valid {
                return Err("presentation.links must contain absolute HTTPS URLs without credentials or whitespace");
            }
        }
        Ok(())
    }

    pub(super) fn render(&self, messages: &Messages) -> String {
        let mut links = String::new();
        for (kind, url, label) in [
            ("terms", &self.terms, messages.footer_terms),
            ("privacy", &self.privacy, messages.footer_privacy),
            ("support", &self.support, messages.footer_support),
            ("home", &self.home, messages.footer_home),
        ] {
            if let Some(url) = url {
                write!(
                    links,
                    r#"<a data-service-link="{kind}" href="{}" referrerpolicy="no-referrer" rel="noreferrer noopener">{}</a>"#,
                    escape(url),
                    text(label)
                )
                .expect("writing to String");
            }
        }
        if links.is_empty() {
            return links;
        }
        format!(
            r#"<footer class="service-links"><nav aria-label="{}">{links}</nav></footer>"#,
            text(messages.footer_navigation)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::{Locale, PresentationSettings};
    use serde_json::json;

    #[test]
    fn configured_links_are_literal_destinations_with_localized_labels() {
        let links: FooterLinks = serde_json::from_value(json!({
            "terms": "https://issuer.example/terms?edition=1&lang=all",
            "privacy": "https://service.example/privacy",
            "support": "https://service.example/contact",
            "home": "https://service.example/"
        }))
        .unwrap();
        let settings = PresentationSettings::default()
            .with_footer(Some(&links), false)
            .unwrap();
        for (locale, terms, home) in [
            (Locale::En, "Terms of service", "Return to service"),
            (Locale::Ja, "利用規約", "サービスに戻る"),
        ] {
            let page =
                super::super::Page::new(settings.for_request(Some(locale.tag()), None), "", "")
                    .render();
            assert!(page.contains("https://issuer.example/terms?edition=1&amp;lang=all"));
            assert!(page.contains(&format!(">{terms}</a>")));
            assert!(page.contains(&format!(">{home}</a>")));
            assert_eq!(
                page.matches(r#"referrerpolicy="no-referrer" rel="noreferrer noopener""#)
                    .count(),
                4
            );
        }
        assert!(FooterLinks::default()
            .render(settings.for_request(None, None).messages())
            .is_empty());
    }

    #[test]
    fn builtin_header_appears_once_with_either_footer_preference() {
        for hide in [false, true] {
            let settings = PresentationSettings::default()
                .with_footer(None, hide)
                .unwrap();
            let page = super::super::Page::new(settings.for_request(None, None), "", "").render();
            assert!(page.contains(r#"<span class="brand-name">Aegaeon</span>"#));
            assert_eq!(page.matches(r#"<svg class="brand-mark""#).count(), 1);
            assert!(!page.contains("<footer"));
        }
    }

    #[test]
    fn invalid_destinations_and_unrecognized_roles_are_rejected() {
        for value in [
            "/local",
            "file:///tmp/test",
            "http://service.example/",
            "https://",
            "https:///path",
            "https://u:p@service.example/",
            "https://@service.example/",
            "https://service.example/a b",
            "https://service.example/\n",
            "https://service.example\\path",
        ] {
            let links: FooterLinks = serde_json::from_value(json!({"home": value})).unwrap();
            assert!(
                PresentationSettings::default()
                    .with_footer(Some(&links), false)
                    .is_err(),
                "{value:?}"
            );
        }
        assert!(serde_json::from_value::<FooterLinks>(
            json!({"redirectUri":"https://service.example/"})
        )
        .is_err());
    }
}
