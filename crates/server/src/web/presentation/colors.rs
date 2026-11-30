//! Validate the same opaque colors that the hosted page renders.
mod rgb;

use rgb::Rgb;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Theme {
    primary: Rgb,
    primary_hover: Rgb,
    on_primary: Rgb,
    link: Rgb,
    focus: Rgb,
    page: Rgb,
    surface: Rgb,
    body_text: Rgb,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    heading_text: Option<Rgb>,
    border: Rgb,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrandColors {
    light: Theme,
    dark: Theme,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContrastFailure {
    scheme: &'static str,
    foreground: &'static str,
    background: &'static str,
    measured_ratio: f64,
    required_ratio: f64,
}

impl Theme {
    fn stylesheet(
        &self,
        scheme: &'static str,
        error_text: Rgb,
        error_surface: Rgb,
        failures: &mut Vec<ContrastFailure>,
    ) -> String {
        let heading = self.heading_text.unwrap_or(self.body_text);
        let subtle = self.surface.mix(self.border, 20);
        let muted = self.body_text.mix(self.surface, 15);
        let control_border = if self.border.contrast(self.surface) >= 3.0 {
            self.border
        } else {
            self.body_text
        };
        let mut check = |(foreground, fg): (&'static str, Rgb),
                         (background, bg): (&'static str, Rgb),
                         required_ratio| {
            let measured_ratio = fg.contrast(bg);
            if measured_ratio < required_ratio {
                failures.push(ContrastFailure {
                    scheme,
                    foreground,
                    background,
                    measured_ratio,
                    required_ratio,
                });
            }
        };
        let panel = ("surface", self.surface);
        for surface in [("page", self.page), panel] {
            for text in [
                ("bodyText", self.body_text),
                ("mutedText", muted),
                ("link", self.link),
            ] {
                check(text, surface, 4.5);
            }
            check(("focus", self.focus), surface, 3.0);
        }
        // The brand is at least 24px even on narrow screens; the card also contains small h2s.
        check(("headingText", heading), ("page", self.page), 3.0);
        check(("headingText", heading), panel, 4.5);
        check(("bodyText", self.body_text), ("subtleSurface", subtle), 4.5);
        check(("controlBorder", control_border), panel, 3.0);
        check(("mutedText", muted), ("subtleSurface", subtle), 3.0);
        for button in [
            ("primary", self.primary),
            ("primaryHover", self.primary_hover),
        ] {
            check(("onPrimary", self.on_primary), button, 4.5);
            check(button, panel, 3.0);
        }
        check(
            ("errorText", error_text),
            ("errorSurface", error_surface),
            4.5,
        );
        // Either the filled alert or its fixed outline must distinguish it from the card.
        if error_surface.contrast(self.surface) < 3.0 {
            check(("errorBorder", error_text), panel, 3.0);
        }
        format!(
            ":root{{--primary:{};--primary-hover:{};--on-primary:{};--link:{};--focus:{};\
             --bg:{};--panel:{};--fg:{};--heading:{};--border:{};--border-muted:{};\
             --subtle:{};--muted:{};--input-border:{};--secondary-border:{};--error-fg:{error_text};--error-bg:{error_surface};--alert-outline:1px solid var(--error-fg)}}",
            self.primary, self.primary_hover, self.on_primary, self.link, self.focus,
            self.page, self.surface, self.body_text, heading, self.border, self.surface.mix(self.border, 65),
            subtle, muted, control_border, control_border,
        )
    }
}

impl BrandColors {
    pub(super) fn stylesheet(&self) -> Result<String, Vec<ContrastFailure>> {
        let mut failures = Vec::new();
        let light = self
            .light
            .stylesheet("light", Rgb(0xce2c31), Rgb(0xfeebec), &mut failures);
        let dark = self
            .dark
            .stylesheet("dark", Rgb(0xff9592), Rgb(0x3b1219), &mut failures);
        if failures.is_empty() {
            Ok(format!(
                "{light}@media (prefers-color-scheme: dark){{{dark}}}"
            ))
        } else {
            Err(failures)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_uses_unrounded_values_and_checks_small_headings() {
        let mut value = crate::web::presentation::fixture_palette();
        value["light"]["headingText"] = "#657b7a".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        let failures = palette.stylesheet().unwrap_err();
        assert_eq!(failures.len(), 1);
        let failure = &failures[0];
        assert_eq!(
            (failure.scheme, failure.foreground, failure.background),
            ("light", "headingText", "surface")
        );
        assert!((4.499..4.5).contains(&failure.measured_ratio));
        assert_eq!(failure.required_ratio, 4.5);
    }

    #[test]
    fn an_extreme_card_still_needs_a_distinguishable_alert() {
        let mut value = crate::web::presentation::fixture_palette();
        value["light"]["surface"] = "#969696".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        let failures = palette.stylesheet().unwrap_err();
        assert!(failures.iter().any(|f| f.scheme == "light"
            && f.foreground == "errorBorder"
            && f.background == "surface"
            && f.required_ratio == 3.0));
    }
}
