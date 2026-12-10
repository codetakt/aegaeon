//! Validate the same opaque colors that the hosted page renders.
mod picker;
mod rgb;
mod sign_in;

use picker::{deserialize_non_null, PickerStyle};
use rgb::Rgb;
use serde::{Deserialize, Serialize};

const LIGHT_ALERT: (Rgb, Rgb) = (Rgb(0xce2c31), Rgb(0xfeebec));
const DARK_ALERT: (Rgb, Rgb) = (Rgb(0xff9592), Rgb(0x3b1219));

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
    #[serde(
        default,
        deserialize_with = "deserialize_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    picker_style: Option<PickerStyle>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    picker_background: Option<Rgb>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    picker_hover_background: Option<Rgb>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    picker_text: Option<Rgb>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    picker_border: Option<Rgb>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrandColors {
    light: Theme,
    dark: Theme,
}

#[derive(Debug, Serialize)]
pub(crate) struct PaletteReview {
    pub(crate) fingerprint: String,
    pub(crate) diagnostics: serde_json::Value,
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrimaryActions {
    configured_foreground: Rgb,
    normal: ControlState,
    hover: ControlState,
    focus: Rgb,
}

#[derive(Serialize)]
struct ControlState {
    background: Rgb,
    foreground: Rgb,
    border: Rgb,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorNotice {
    background: Rgb,
    foreground: Rgb,
    border: Rgb,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_border_warning: Option<ContrastFailure>,
}

#[derive(Serialize)]
struct ControlStates {
    normal: ControlState,
    hover: ControlState,
    focus: Rgb,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecisionInformation {
    text: Rgb,
    label: Rgb,
    link: Rgb,
    focus: Rgb,
    provider_attribution: Rgb,
}

impl Theme {
    fn error_notice(&self, scheme: &'static str, (text, background): (Rgb, Rgb)) -> ErrorNotice {
        let border = if background.contrast(self.surface) < 3.0 {
            text.legible_on(self.surface, 3.0)
        } else {
            text
        };
        ErrorNotice {
            background,
            foreground: text,
            border,
            original_border_warning: (border != text).then(|| ContrastFailure {
                scheme,
                foreground: "errorBorder",
                background: "surface",
                measured_ratio: text.contrast(self.surface),
                required_ratio: 3.0,
            }),
        }
    }

    fn decision_information(&self) -> DecisionInformation {
        let muted = self.muted_text();
        DecisionInformation {
            text: self.body_text.legible_on(self.surface, 4.5),
            label: muted.legible_on(self.surface, 4.5),
            link: self.link.legible_on(self.surface, 4.5),
            focus: self.focus.legible_on(self.surface, 3.0),
            provider_attribution: muted.legible_on(self.page, 4.5),
        }
    }

    fn action_state(&self, background: Rgb, label_contrast: f64) -> ControlState {
        ControlState {
            background,
            foreground: self.on_primary.legible_on(background, label_contrast),
            border: if background.contrast(self.surface) >= 3.0 {
                background
            } else {
                self.border.legible_on(self.surface, 3.0)
            },
        }
    }

    fn primary_actions(&self) -> PrimaryActions {
        PrimaryActions {
            configured_foreground: self.on_primary,
            normal: self.action_state(self.primary, 2.5),
            hover: self.action_state(self.primary_hover, 2.5),
            focus: self.focus.legible_on(self.surface, 3.0),
        }
    }

    fn subtle_surface(&self) -> Rgb {
        self.surface.mix(self.border, 20)
    }

    fn muted_text(&self) -> Rgb {
        self.body_text.mix(self.surface, 15)
    }

    fn control_border(&self) -> Rgb {
        if self.border.contrast(self.surface) >= 3.0 {
            self.border
        } else {
            self.body_text
        }
    }

    fn secondary_actions(&self) -> ControlStates {
        let state = |background: Rgb, border: Rgb| ControlState {
            background,
            foreground: self.body_text.legible_on(background, 4.5),
            border: border.legible_on(self.surface, 3.0),
        };
        ControlStates {
            normal: state(self.surface, self.control_border()),
            hover: state(self.subtle_surface(), self.muted_text()),
            focus: self.focus.legible_on(self.surface, 3.0),
        }
    }

    fn stylesheet(
        &self,
        scheme: &'static str,
        (error_text, error_surface): (Rgb, Rgb),
        failures: &mut Vec<ContrastFailure>,
    ) -> String {
        let heading = self.heading_text.unwrap_or(self.body_text);
        let subtle = self.subtle_surface();
        let muted = self.muted_text();
        let control_border = self.control_border();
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
        let subtle_surface = ("subtleSurface", subtle);
        for surface in [("page", self.page), panel, subtle_surface] {
            for text in [
                ("bodyText", self.body_text),
                ("mutedText", muted),
                ("link", self.link),
            ] {
                check(text, surface, 4.5);
            }
        }
        // Both the service name and h1 stay at least 24px on narrow screens.
        // Smaller h2 headings inherit ordinary body text.
        for surface in [("page", self.page), panel] {
            check(("headingText", heading), surface, 3.0);
            check(("focus", self.focus), surface, 3.0);
        }
        check(("controlBorder", control_border), panel, 3.0);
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
        let error_border = self
            .error_notice(scheme, (error_text, error_surface))
            .border;
        if error_surface.contrast(self.surface) < 3.0 {
            check(("errorBorder", error_border), panel, 3.0);
        }
        let primary = self.primary_actions();
        let picker = self.picker_options();
        let secondary = self.secondary_actions();
        let disclosure = self.decision_information();
        let login = self.sign_in_fields();
        format!(
            ":root{{--primary:{};--primary-hover:{};--on-primary:{};--on-primary-hover:{};--link:{};--focus:{};\
             --primary-border:{};--primary-hover-border:{};--primary-focus:{};\
             --picker-bg:{};--picker-hover-bg:{};--picker-fg:{};--picker-hover-fg:{};\
             --picker-identifier-fg:{};--picker-hover-identifier-fg:{};\
             --picker-border:{};--picker-hover-border:{};--picker-focus:{};\
             --secondary-fg:{};--secondary-hover-fg:{};--secondary-hover-border:{};--secondary-focus:{};\
             --decision-text:{};--decision-label:{};--decision-link:{};--decision-focus:{};--attribution-fg:{};\
             --login-text:{};--login-focus:{};--login-border:{};--login-hover-border:{};\
             --login-autofill:inset 0 0 0 100vmax var(--panel);\
             --bg:{};--panel:{};--fg:{};--heading:{};--border:{};--border-muted:{};\
             --subtle:{};--muted:{};--input-border:{};--secondary-border:{};--error-fg:{error_text};--error-bg:{error_surface};--alert-outline:1px solid {error_border}}}",
            self.primary, self.primary_hover, primary.normal.foreground, primary.hover.foreground, self.link, self.focus,
            primary.normal.border, primary.hover.border, primary.focus,
            picker.normal.background, picker.hover.background,
            picker.normal.foreground, picker.hover.foreground,
            picker.normal.effective_identifier_foreground(),
            picker.hover.effective_identifier_foreground(),
            picker.normal.border, picker.hover.border, picker.focus,
            secondary.normal.foreground, secondary.hover.foreground, secondary.hover.border, secondary.focus,
            disclosure.text, disclosure.label, disclosure.link, disclosure.focus, disclosure.provider_attribution,
            login.foreground, login.focus, login.border, login.hover_border,
            self.page, self.surface, self.body_text, heading, self.border, self.surface.mix(self.border, 65),
            subtle, muted, control_border, secondary.normal.border,
        )
    }
}

impl BrandColors {
    pub(super) fn error_notice_preview(&self) -> serde_json::Value {
        serde_json::json!({
            "light": self.light.error_notice("light", LIGHT_ALERT),
            "dark": self.dark.error_notice("dark", DARK_ALERT),
        })
    }

    pub(super) fn decision_information_preview(&self) -> serde_json::Value {
        serde_json::json!({"light": self.light.decision_information(), "dark": self.dark.decision_information()})
    }

    pub(super) fn primary_action_preview(&self) -> serde_json::Value {
        serde_json::json!({"light": self.light.primary_actions(), "dark": self.dark.primary_actions()})
    }

    pub(super) fn picker_preview(&self) -> serde_json::Value {
        serde_json::json!({"light": self.light.picker_options(), "dark": self.dark.picker_options()})
    }

    #[cfg(test)]
    pub(crate) fn picker_preview_json(&self) -> serde_json::Value {
        self.picker_preview()
    }

    pub(super) fn secondary_action_preview(&self) -> serde_json::Value {
        serde_json::json!({"light": self.light.secondary_actions(), "dark": self.dark.secondary_actions()})
    }

    fn render(&self) -> (String, Vec<ContrastFailure>) {
        let mut failures = Vec::new();
        let light = self.light.stylesheet("light", LIGHT_ALERT, &mut failures);
        let dark = self.dark.stylesheet("dark", DARK_ALERT, &mut failures);
        (
            format!("{light}@media (prefers-color-scheme: dark){{{dark}}}"),
            failures,
        )
    }

    fn diagnostics<T: Serialize>(&self, pairs: &[T]) -> serde_json::Value {
        serde_json::json!({
            "field": "presentation.colors",
            "pairs": pairs,
            "primaryActions": self.primary_action_preview(),
            "pickerOptions": self.picker_preview(),
            "secondaryActions": self.secondary_action_preview(),
            "signInFields": self.sign_in_field_preview(),
            "decisionInformation": self.decision_information_preview(),
            "errorNotice": self.error_notice_preview(),
        })
    }

    pub(crate) fn review(&self) -> Option<PaletteReview> {
        if !self.blocking_picker_failures().is_empty() {
            return None;
        }
        let (_, failures) = self.render();
        (!failures.is_empty()).then(|| self.review_failures(&failures))
    }

    fn review_failures(&self, failures: &[ContrastFailure]) -> PaletteReview {
        let diagnostics = self.diagnostics(failures);
        // Include the canonical requested colors as well as the actual protected
        // controls. Equal contrast ratios alone do not identify an operator's choice.
        let version = if self.uses_picker_options() {
            "hosted-palette/v2"
        } else {
            "hosted-palette/v1"
        };
        let scope = serde_json::json!([version, self, diagnostics]);
        let fingerprint = aegaeon_crypto::hash::sha256_hex(scope.to_string().as_bytes());
        PaletteReview {
            fingerprint,
            diagnostics,
        }
    }

    pub(super) fn reviewed_stylesheet(
        &self,
        accepted: Option<&str>,
    ) -> Result<String, serde_json::Value> {
        let blocking = self.blocking_picker_failures();
        if !blocking.is_empty() {
            return Err(self.diagnostics(&blocking));
        }
        let (css, failures) = self.render();
        if failures.is_empty() {
            return Ok(css);
        }
        let review = self.review_failures(&failures);
        if accepted == Some(review.fingerprint.as_str()) {
            Ok(css)
        } else {
            Err(review.diagnostics)
        }
    }

    #[cfg(test)]
    pub(super) fn stylesheet(&self) -> Result<String, Vec<ContrastFailure>> {
        let (css, failures) = self.render();
        if failures.is_empty() {
            Ok(css)
        } else {
            Err(failures)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_palette_keeps_primary_ink_above_the_cutoff_and_rechecks_both_themes() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["primary"] = "#5CA6B6".into();
        raw["light"]["primaryHover"] = "#ffffff".into();
        let palette: BrandColors = serde_json::from_value(raw.clone()).unwrap();
        let receipt = palette.review().unwrap();
        // This recorded v1 acknowledgment must load on every replica.
        assert_eq!(
            receipt.fingerprint,
            "3b5d011e1f3f21dcc11ebdf68a8c963da2058fe7cdc4099afb340d8bd84cc369"
        );
        assert_eq!(
            palette.reviewed_stylesheet(None).unwrap_err(),
            receipt.diagnostics
        );
        let css = palette
            .reviewed_stylesheet(Some(&receipt.fingerprint))
            .unwrap();
        assert!(css.contains("--primary:#5ca6b6;--primary-hover:#ffffff;--on-primary:#ffffff;--on-primary-hover:#000000;"));
        // A change in the opposite scheme invalidates the original review,
        // including when it does not introduce any new below-benchmark pair.
        raw["dark"]["page"] = "#111111".into();
        let changed: BrandColors = serde_json::from_value(raw).unwrap();
        assert!(changed
            .reviewed_stylesheet(Some(&receipt.fingerprint))
            .is_err());
    }

    #[test]
    fn decision_labels_use_the_card_and_attribution_uses_the_page() {
        let mut value = crate::web::presentation::fixture_palette();
        for (scheme, surface, page) in [
            ("light", "#777777", "#000000"),
            ("dark", "#747474", "#ffffff"),
        ] {
            for role in ["bodyText", "surface", "link", "focus"] {
                value[scheme][role] = surface.into();
            }
            value[scheme]["page"] = page.into();
        }
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        for theme in [&palette.light, &palette.dark] {
            let colors = theme.decision_information();
            for ink in [colors.text, colors.label, colors.link] {
                assert!(ink.contrast(theme.surface) >= 4.5);
            }
            assert!(colors.focus.contrast(theme.surface) >= 3.0);
            assert_eq!(colors.provider_attribution, theme.muted_text());
            assert!(colors.provider_attribution.contrast(theme.page) >= 4.5);
        }
        assert!(palette.stylesheet().is_err());
    }

    #[test]
    fn login_fields_keep_readable_ink_and_edges_when_the_configured_colors_match() {
        let mut value = crate::web::presentation::fixture_palette();
        for (scheme, surface) in [("light", "#777777"), ("dark", "#747474")] {
            for role in ["bodyText", "surface", "border", "focus"] {
                value[scheme][role] = surface.into();
            }
        }
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        for (theme, scheme, expected) in [
            (&palette.light, "light", "#000000"),
            (&palette.dark, "dark", "#ffffff"),
        ] {
            let mut failures = Vec::new();
            let css = theme.stylesheet(scheme, (Rgb(0xffffff), Rgb(0)), &mut failures);
            for role in [
                "login-text",
                "login-focus",
                "login-border",
                "login-hover-border",
            ] {
                assert!(css.contains(&format!("--{role}:{expected};")));
            }
            assert!(failures
                .iter()
                .any(|failure| failure.foreground == "bodyText"
                    && failure.background == "surface"
                    && failure.measured_ratio == 1.0));
        }
    }

    #[test]
    fn secondary_labels_follow_their_own_background_when_hovered() {
        let mut value = crate::web::presentation::fixture_palette();
        for (scheme, gray, border) in [
            ("light", "#777777", "#000000"),
            ("dark", "#747474", "#ffffff"),
        ] {
            for role in ["surface", "bodyText", "focus"] {
                value[scheme][role] = gray.into();
            }
            value[scheme]["border"] = border.into();
        }
        let colors: BrandColors = serde_json::from_value(value).unwrap();
        for theme in [&colors.light, &colors.dark] {
            let controls = theme.secondary_actions();
            assert_ne!(controls.normal.foreground, controls.hover.foreground);
            assert_eq!(controls.normal.background, theme.surface);
            assert_eq!(controls.hover.background, theme.subtle_surface());
            assert!(controls.focus.contrast(theme.surface) >= 3.0);
            for state in [controls.normal, controls.hover] {
                assert!(state.foreground.contrast(state.background) >= 4.5);
                assert!(state.border.contrast(theme.surface) >= 3.0);
            }
        }
    }

    #[test]
    fn picker_names_boundaries_and_focus_remain_visible_on_a_mid_gray_surface() {
        let mut value = crate::web::presentation::fixture_palette();
        for key in ["primary", "onPrimary", "surface", "border", "focus"] {
            value["light"][key] = "#767676".into();
        }
        value["light"]["primaryHover"] = "#242424".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        let theme = &palette.light;
        let picker = theme.picker_options();
        assert_eq!(picker.normal.background, theme.primary);
        assert_eq!(picker.hover.background, theme.primary_hover);
        assert_eq!(picker.normal.foreground, Rgb(0x000000));
        assert_eq!(picker.hover.foreground, Rgb(0xffffff));
        assert!(picker.focus.contrast(theme.surface) >= 3.0);
        for state in [picker.normal, picker.hover] {
            assert!(state.foreground.contrast(state.background) >= 4.5);
            assert!(state.border.contrast(theme.surface) >= 3.0);
        }
    }

    #[test]
    fn primary_labels_keep_the_background_and_use_the_unrounded_cutoff() {
        let white = Rgb(0xffffff);
        let black = Rgb(0);
        let mut palette: BrandColors =
            serde_json::from_value(crate::web::presentation::fixture_palette()).unwrap();
        for (background, configured, expected) in [
            (Rgb(0xa6a58f), white, black), // 2.4999745:1
            (Rgb(0xa4a68a), white, white), // 2.5000043:1
            (Rgb(0x111111), black, white),
        ] {
            palette.light.primary = background;
            palette.light.on_primary = configured;
            let state = palette.light.primary_actions().normal;
            assert_eq!(state.background, background);
            assert_eq!(state.foreground, expected);
            if expected != configured {
                assert!(expected.contrast(background) >= 4.5);
            }
        }
    }

    #[test]
    fn large_heading_contrast_is_checked_without_rounding() {
        let mut value = crate::web::presentation::fixture_palette();
        value["light"]["headingText"] = "#549d78".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        let failures = palette.stylesheet().unwrap_err();
        assert_eq!(failures.len(), 1);
        let failure = &failures[0];
        assert_eq!(
            (failure.scheme, failure.foreground, failure.background),
            ("light", "headingText", "page")
        );
        assert!((2.999..3.0).contains(&failure.measured_ratio));
        assert_eq!(failure.required_ratio, 3.0);
    }

    #[test]
    fn muted_text_and_links_need_text_contrast_on_the_derived_surface() {
        let mut value = crate::web::presentation::fixture_palette();
        let light = &mut value["light"];
        light["page"] = "#ffffff".into();
        light["bodyText"] = "#505050".into();
        light["border"] = "#1e1e1e".into();
        light["link"] = "#6a6a6a".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        let failures = palette.stylesheet().unwrap_err();
        assert_eq!(failures.len(), 2);
        for role in ["mutedText", "link"] {
            assert!(failures.iter().any(|f| f.scheme == "light"
                && f.foreground == role
                && f.background == "subtleSurface"
                && (3.0..4.5).contains(&f.measured_ratio)
                && f.required_ratio == 4.5));
        }
    }

    #[test]
    fn an_alert_preserves_its_text_and_reports_a_visible_edge_in_each_scheme() {
        let mut value = crate::web::presentation::fixture_palette();
        value["light"]["surface"] = "#969696".into();
        value["dark"]["surface"] = "#666666".into();
        let palette: BrandColors = serde_json::from_value(value).unwrap();
        for (scheme, theme, fixed, border) in [
            ("light", &palette.light, LIGHT_ALERT, Rgb(0x000000)),
            ("dark", &palette.dark, DARK_ALERT, Rgb(0xffffff)),
        ] {
            let notice = theme.error_notice(scheme, fixed);
            assert_eq!((notice.foreground, notice.background), fixed);
            assert!(notice.foreground.contrast(notice.background) >= 4.5);
            assert_eq!(notice.border, border);
            assert!(border.contrast(theme.surface) >= 3.0);
            let mut failures = Vec::new();
            let css = theme.stylesheet(scheme, fixed, &mut failures);
            assert!(css.contains(&format!("--alert-outline:1px solid {border}")));
            assert!(failures.iter().all(|f| f.foreground != "errorBorder"));
            let warning = notice.original_border_warning.unwrap();
            assert_eq!(warning.scheme, scheme);
            assert_eq!(
                (warning.foreground, warning.background),
                ("errorBorder", "surface")
            );
            assert!(warning.measured_ratio < warning.required_ratio);
        }
    }
}
