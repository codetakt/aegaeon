use super::{BrandColors, Rgb, Theme};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum PickerStyle {
    Filled,
    Outlined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PickerState {
    pub(super) background: Rgb,
    pub(super) foreground: Rgb,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identifier_foreground: Option<Rgb>,
    pub(super) border: Rgb,
}

impl PickerState {
    pub(super) fn effective_identifier_foreground(self) -> Rgb {
        self.identifier_foreground.unwrap_or(self.foreground)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) struct PickerOptions {
    pub(super) normal: PickerState,
    pub(super) hover: PickerState,
    pub(super) focus: Rgb,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BlockingPickerFailure {
    pub(super) scheme: &'static str,
    pub(super) state: &'static str,
    pub(super) foreground: &'static str,
    pub(super) background: &'static str,
    pub(super) measured_ratio: f64,
    pub(super) required_ratio: f64,
    pub(super) acknowledgeable: bool,
}

pub(super) fn deserialize_non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl Theme {
    pub(super) fn has_picker_options(&self) -> bool {
        self.picker_style.is_some()
            || self.picker_background.is_some()
            || self.picker_hover_background.is_some()
            || self.picker_text.is_some()
            || self.picker_border.is_some()
    }

    pub(super) fn picker_options(&self) -> PickerOptions {
        if !self.has_picker_options() {
            let normal = self.action_state(self.primary, 4.5);
            let hover = self.action_state(self.primary_hover, 4.5);
            return PickerOptions {
                normal: PickerState {
                    background: normal.background,
                    foreground: normal.foreground,
                    identifier_foreground: None,
                    border: normal.border,
                },
                hover: PickerState {
                    background: hover.background,
                    foreground: hover.foreground,
                    identifier_foreground: None,
                    border: hover.border,
                },
                focus: self.focus.legible_on(self.surface, 3.0),
            };
        }

        let style = self.picker_style.unwrap_or(PickerStyle::Filled);
        let fallback_border = self.border.legible_on(self.surface, 3.0);
        let (normal_bg, hover_bg, name_fg, ident_fg, normal_border, hover_border) = match style {
            PickerStyle::Filled => {
                let normal_bg = self.picker_background.unwrap_or(self.primary);
                let hover_bg = self.picker_hover_background.unwrap_or(self.primary_hover);
                let text = self.picker_text.unwrap_or(self.on_primary);
                let edge = |bg: Rgb| {
                    self.picker_border.unwrap_or_else(|| {
                        if bg.contrast(self.surface) >= 3.0 {
                            bg
                        } else {
                            fallback_border
                        }
                    })
                };
                (
                    normal_bg,
                    hover_bg,
                    text,
                    text,
                    edge(normal_bg),
                    edge(hover_bg),
                )
            }
            PickerStyle::Outlined => {
                let normal_bg = self.picker_background.unwrap_or(self.surface);
                let hover_bg = self
                    .picker_hover_background
                    .unwrap_or_else(|| self.subtle_surface());
                let name_fg = self.picker_text.unwrap_or(self.body_text);
                let ident_fg = self.picker_text.unwrap_or_else(|| self.muted_text());
                let border = self.picker_border.unwrap_or_else(|| {
                    if self.primary.contrast(self.surface) >= 3.0 {
                        self.primary
                    } else {
                        fallback_border
                    }
                });
                (normal_bg, hover_bg, name_fg, ident_fg, border, border)
            }
        };

        PickerOptions {
            normal: PickerState {
                background: normal_bg,
                foreground: name_fg,
                identifier_foreground: Some(ident_fg),
                border: normal_border,
            },
            hover: PickerState {
                background: hover_bg,
                foreground: name_fg,
                identifier_foreground: Some(ident_fg),
                border: hover_border,
            },
            focus: self.focus.legible_on(self.surface, 3.0),
        }
    }

    pub(super) fn blocking_picker_failures(
        &self,
        scheme: &'static str,
        out: &mut Vec<BlockingPickerFailure>,
    ) {
        if !self.has_picker_options() {
            return;
        }
        let picker = self.picker_options();
        for (state_name, bg_role, state) in [
            ("normal", "pickerBackground", picker.normal),
            ("hover", "pickerHoverBackground", picker.hover),
        ] {
            let name_ratio = state.foreground.contrast(state.background);
            if name_ratio < 4.5 {
                out.push(BlockingPickerFailure {
                    scheme,
                    state: state_name,
                    foreground: "pickerName",
                    background: bg_role,
                    measured_ratio: name_ratio,
                    required_ratio: 4.5,
                    acknowledgeable: false,
                });
            }
            let ident_fg = state.effective_identifier_foreground();
            let ident_ratio = ident_fg.contrast(state.background);
            if ident_ratio < 4.5 {
                out.push(BlockingPickerFailure {
                    scheme,
                    state: state_name,
                    foreground: "pickerIdentifier",
                    background: bg_role,
                    measured_ratio: ident_ratio,
                    required_ratio: 4.5,
                    acknowledgeable: false,
                });
            }
            if let Some(border) = self.picker_border {
                let border_ratio = border.contrast(self.surface);
                if border_ratio < 3.0 {
                    out.push(BlockingPickerFailure {
                        scheme,
                        state: state_name,
                        foreground: "pickerBorder",
                        background: "surface",
                        measured_ratio: border_ratio,
                        required_ratio: 3.0,
                        acknowledgeable: false,
                    });
                }
            }
        }
    }
}

impl BrandColors {
    pub(super) fn uses_picker_options(&self) -> bool {
        self.light.has_picker_options() || self.dark.has_picker_options()
    }

    pub(super) fn blocking_picker_failures(&self) -> Vec<BlockingPickerFailure> {
        let mut blocking = Vec::new();
        self.light.blocking_picker_failures("light", &mut blocking);
        self.dark.blocking_picker_failures("dark", &mut blocking);
        blocking
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quickcheck::{Arbitrary, Gen, QuickCheck};

    #[derive(Clone, Copy, Debug)]
    struct ArbRgb(Rgb);

    impl Arbitrary for ArbRgb {
        fn arbitrary(g: &mut Gen) -> Self {
            let r = u32::from(u8::arbitrary(g));
            let gr = u32::from(u8::arbitrary(g));
            let b = u32::from(u8::arbitrary(g));
            Self(Rgb((r << 16) | (gr << 8) | b))
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ArbPickerStyle(PickerStyle);

    impl Arbitrary for ArbPickerStyle {
        fn arbitrary(g: &mut Gen) -> Self {
            if bool::arbitrary(g) {
                Self(PickerStyle::Filled)
            } else {
                Self(PickerStyle::Outlined)
            }
        }
    }

    #[derive(Clone, Debug)]
    struct ArbTheme(Theme);

    impl Arbitrary for ArbTheme {
        fn arbitrary(g: &mut Gen) -> Self {
            Self(Theme {
                primary: ArbRgb::arbitrary(g).0,
                primary_hover: ArbRgb::arbitrary(g).0,
                on_primary: ArbRgb::arbitrary(g).0,
                link: ArbRgb::arbitrary(g).0,
                focus: ArbRgb::arbitrary(g).0,
                page: ArbRgb::arbitrary(g).0,
                surface: ArbRgb::arbitrary(g).0,
                body_text: ArbRgb::arbitrary(g).0,
                heading_text: Option::<ArbRgb>::arbitrary(g).map(|c| c.0),
                border: ArbRgb::arbitrary(g).0,
                picker_style: None,
                picker_background: None,
                picker_hover_background: None,
                picker_text: None,
                picker_border: None,
            })
        }
    }

    #[derive(Clone, Debug)]
    struct ArbOptedInTheme(Theme);

    impl Arbitrary for ArbOptedInTheme {
        fn arbitrary(g: &mut Gen) -> Self {
            let mut theme = ArbTheme::arbitrary(g).0;
            theme.picker_style = Option::<ArbPickerStyle>::arbitrary(g).map(|s| s.0);
            theme.picker_background = Option::<ArbRgb>::arbitrary(g).map(|c| c.0);
            theme.picker_hover_background = Option::<ArbRgb>::arbitrary(g).map(|c| c.0);
            theme.picker_text = Option::<ArbRgb>::arbitrary(g).map(|c| c.0);
            theme.picker_border = Option::<ArbRgb>::arbitrary(g).map(|c| c.0);
            if !theme.has_picker_options() {
                theme.picker_style = Some(ArbPickerStyle::arbitrary(g).0);
            }
            Self(theme)
        }
    }

    #[test]
    fn rejects_explicit_null_unknown_style_and_invalid_hex() {
        for field in [
            "pickerStyle",
            "pickerBackground",
            "pickerHoverBackground",
            "pickerText",
            "pickerBorder",
        ] {
            for scheme in ["light", "dark"] {
                let mut raw = crate::web::presentation::fixture_palette();
                raw[scheme][field] = serde_json::Value::Null;
                assert!(
                    serde_json::from_value::<BrandColors>(raw).is_err(),
                    "explicit null must fail for {scheme}.{field}"
                );
            }
        }
        for bad_style in [
            serde_json::json!("ghost"),
            serde_json::json!("FILLED"),
            serde_json::json!("Outlined"),
            serde_json::json!(""),
            serde_json::json!(123),
        ] {
            let mut raw = crate::web::presentation::fixture_palette();
            raw["light"]["pickerStyle"] = bad_style.clone();
            assert!(
                serde_json::from_value::<BrandColors>(raw).is_err(),
                "invalid pickerStyle {bad_style} must fail"
            );
        }
        for field in [
            "pickerBackground",
            "pickerHoverBackground",
            "pickerText",
            "pickerBorder",
        ] {
            for bad_hex in ["#123", "#12345678", "transparent", "var(--fg)", "#GGGGGG"] {
                let mut raw = crate::web::presentation::fixture_palette();
                raw["dark"][field] = bad_hex.into();
                assert!(
                    serde_json::from_value::<BrandColors>(raw).is_err(),
                    "invalid color {bad_hex} must fail for {field}"
                );
            }
        }
    }

    #[test]
    fn canonical_serialization_omits_absent_and_preserves_explicit_filled() {
        let legacy: BrandColors =
            serde_json::from_value(crate::web::presentation::fixture_palette()).unwrap();
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        for scheme in ["light", "dark"] {
            let obj = legacy_json[scheme].as_object().unwrap();
            for field in [
                "pickerStyle",
                "pickerBackground",
                "pickerHoverBackground",
                "pickerText",
                "pickerBorder",
            ] {
                assert!(
                    !obj.contains_key(field),
                    "legacy must omit {scheme}.{field}"
                );
            }
        }
        let legacy_preview = legacy.picker_preview();
        for scheme in ["light", "dark"] {
            for state in ["normal", "hover"] {
                assert!(
                    legacy_preview[scheme][state]
                        .as_object()
                        .unwrap()
                        .get("identifierForeground")
                        .is_none(),
                    "legacy preview must omit identifierForeground"
                );
            }
        }

        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["pickerStyle"] = "filled".into();
        raw["light"]["pickerBackground"] = "#1A2B3C".into();
        let opted: BrandColors = serde_json::from_value(raw).unwrap();
        let serialized = serde_json::to_value(&opted).unwrap();
        assert_eq!(serialized["light"]["pickerStyle"], "filled");
        assert_eq!(serialized["light"]["pickerBackground"], "#1a2b3c");
        assert!(serialized["light"].get("pickerHoverBackground").is_none());
        assert!(serialized["dark"].get("pickerStyle").is_none());
    }

    #[test]
    fn outlined_defaults_use_surface_subtle_body_muted_and_keep_border_on_hover() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["pickerStyle"] = "outlined".into();
        raw["light"]["pickerHoverBackground"] = "#e8f0f2".into();
        raw["dark"]["pickerStyle"] = "outlined".into();
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        assert!(palette.blocking_picker_failures().is_empty());

        let light = palette.light.picker_options();
        assert_eq!(light.normal.background, palette.light.surface);
        assert_eq!(light.hover.background, Rgb(0xe8f0f2));
        assert_eq!(light.normal.foreground, palette.light.body_text);
        assert_eq!(
            light.normal.identifier_foreground,
            Some(palette.light.muted_text())
        );
        assert_eq!(light.hover.foreground, palette.light.body_text);
        assert_eq!(
            light.hover.identifier_foreground,
            Some(palette.light.muted_text())
        );
        assert_eq!(light.normal.border, palette.light.primary);
        assert_eq!(light.hover.border, palette.light.primary);

        let dark = palette.dark.picker_options();
        assert_eq!(dark.normal.background, palette.dark.surface);
        assert_eq!(dark.hover.background, palette.dark.subtle_surface());
        assert_eq!(dark.normal.foreground, palette.dark.body_text);
        assert_eq!(
            dark.normal.identifier_foreground,
            Some(palette.dark.muted_text())
        );
        assert_eq!(dark.normal.border, palette.dark.primary);
        assert_eq!(dark.hover.border, palette.dark.primary);

        let css = palette.reviewed_stylesheet(None).unwrap();
        assert!(css.contains(&format!("--picker-bg:{};", palette.light.surface)));
        assert!(css.contains("--picker-hover-bg:#e8f0f2;"));
        assert!(css.contains(&format!(
            "--picker-identifier-fg:{};",
            palette.light.muted_text()
        )));
    }

    #[test]
    fn outlined_falls_back_border_when_primary_is_low_contrast_on_surface() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["primary"] = "#76B4C4".into(); // < 3:1 on #ffffff
        raw["light"]["pickerStyle"] = "outlined".into();
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        assert!(palette.blocking_picker_failures().is_empty());

        let light = palette.light.picker_options();
        let expected_border = palette.light.border.legible_on(palette.light.surface, 3.0);
        assert_eq!(light.normal.border, expected_border);
        assert_eq!(light.hover.border, expected_border);
        assert!(light.normal.border.contrast(palette.light.surface) >= 3.0);

        // Ordinary primary warning still requires v2 acknowledgment.
        let v2_review = palette
            .review()
            .expect("ordinary primary warning needs review");
        assert_ne!(
            v2_review.fingerprint,
            "3b5d011e1f3f21dcc11ebdf68a8c963da2058fe7cdc4099afb340d8bd84cc369"
        );
        // Compute what a hypothetical v1 hash of the same diagnostics/colors would be and verify rejection.
        let v1_scope = serde_json::json!(["hosted-palette/v1", &palette, &v2_review.diagnostics]);
        let fake_v1 = aegaeon_crypto::hash::sha256_hex(v1_scope.to_string().as_bytes());
        assert!(palette.reviewed_stylesheet(Some(&fake_v1)).is_err());
        assert!(palette
            .reviewed_stylesheet(Some(&v2_review.fingerprint))
            .is_ok());
    }

    #[test]
    fn override_only_and_explicit_filled_opt_into_strict_validation() {
        // Explicit "filled" on a low-contrast primary blocks instead of silently repairing onPrimary.
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["primary"] = "#76B4C4".into();
        raw["light"]["pickerStyle"] = "filled".into();
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        let failures = palette.blocking_picker_failures();
        assert_eq!(failures.len(), 2);
        assert!(failures.iter().all(|f| {
            f.scheme == "light"
                && f.state == "normal"
                && f.background == "pickerBackground"
                && !f.acknowledgeable
        }));
        assert!(palette.review().is_none());

        // Each of the 4 color overrides independently opts in with default style = filled.
        for (field, value) in [
            ("pickerBackground", "#112233"),
            ("pickerHoverBackground", "#0f1e2e"),
            ("pickerText", "#ffffff"),
            ("pickerBorder", "#112233"),
        ] {
            let mut raw = crate::web::presentation::fixture_palette();
            raw["light"][field] = value.into();
            let p: BrandColors = serde_json::from_value(raw).unwrap();
            assert!(p.light.has_picker_options(), "{field}");
            assert!(!p.dark.has_picker_options(), "{field}");
            assert!(p.uses_picker_options(), "{field}");
            let preview = p.picker_preview();
            assert!(preview["light"]["normal"]
                .get("identifierForeground")
                .is_some());
            assert!(preview["dark"]["normal"]
                .get("identifierForeground")
                .is_none());
        }
    }

    #[test]
    fn dark_normal_fill_with_white_text_and_unmodified_light_hover_blocks_on_hover() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["pickerStyle"] = "outlined".into();
        raw["light"]["pickerBackground"] = "#102428".into();
        raw["light"]["pickerText"] = "#ffffff".into();
        // pickerHoverBackground omitted -> subtleSurface (~light), white text fails on hover!
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        let failures = palette.blocking_picker_failures();
        assert_eq!(failures.len(), 2);
        assert!(failures.iter().any(|f| f.scheme == "light"
            && f.state == "hover"
            && f.foreground == "pickerName"
            && f.background == "pickerHoverBackground"
            && f.required_ratio == 4.5
            && !f.acknowledgeable));
        assert!(failures.iter().any(|f| f.scheme == "light"
            && f.state == "hover"
            && f.foreground == "pickerIdentifier"
            && f.background == "pickerHoverBackground"
            && f.required_ratio == 4.5
            && !f.acknowledgeable));
        assert!(palette.review().is_none());
    }

    #[test]
    fn mixed_blocking_and_ordinary_warnings_emit_only_blocking_rows_and_all_six_previews() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["primary"] = "#76B4C4".into(); // ordinary warning
        raw["light"]["pickerStyle"] = "outlined".into();
        raw["light"]["pickerText"] = "#bbbbbb".into(); // blocking on light surface & subtleSurface
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        assert!(palette.review().is_none());
        let details = palette.reviewed_stylesheet(None).unwrap_err();
        assert_eq!(details["field"], "presentation.colors");
        for preview in [
            "primaryActions",
            "pickerOptions",
            "secondaryActions",
            "signInFields",
            "decisionInformation",
            "errorNotice",
        ] {
            assert!(details.get(preview).is_some(), "missing preview {preview}");
        }
        let pairs = details["pairs"].as_array().unwrap();
        assert_eq!(pairs.len(), 4); // normal/hover x name/identifier
        for pair in pairs {
            assert_eq!(pair["acknowledgeable"], false);
            assert!(pair["state"] == "normal" || pair["state"] == "hover");
            assert_ne!(pair["foreground"], "onPrimary");
            assert_ne!(pair["background"], "primary");
        }
    }

    #[test]
    fn explicit_picker_border_failure_emits_both_normal_and_hover_rows_with_equal_ratio() {
        let mut raw = crate::web::presentation::fixture_palette();
        raw["light"]["pickerStyle"] = "outlined".into();
        raw["light"]["pickerBorder"] = "#959595".into(); // ~2.98:1 on #ffffff (< 3.0)
        let palette: BrandColors = serde_json::from_value(raw).unwrap();
        let failures = palette.blocking_picker_failures();
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].scheme, "light");
        assert_eq!(failures[0].state, "normal");
        assert_eq!(failures[1].state, "hover");
        assert_eq!(failures[0].foreground, "pickerBorder");
        assert_eq!(failures[1].foreground, "pickerBorder");
        assert_eq!(failures[0].background, "surface");
        assert_eq!(failures[1].background, "surface");
        assert_eq!(failures[0].measured_ratio, failures[1].measured_ratio);
        assert!(failures[0].measured_ratio < 3.0);
        assert_eq!(failures[0].required_ratio, 3.0);
        assert!(!failures[0].acknowledgeable);
        assert!(!failures[1].acknowledgeable);
    }

    #[test]
    fn unrounded_contrast_cutoffs_for_picker_text_and_border() {
        // #767676 on #ffffff is 4.542... (pass); #777777 on #ffffff is 4.478... (fail).
        assert!(Rgb(0x767676).contrast(Rgb(0xffffff)) >= 4.5);
        assert!(Rgb(0x777777).contrast(Rgb(0xffffff)) < 4.5);
        // #949494 on #ffffff is 3.03... (pass); #959595 on #ffffff is 2.98... (fail).
        assert!(Rgb(0x949494).contrast(Rgb(0xffffff)) >= 3.0);
        assert!(Rgb(0x959595).contrast(Rgb(0xffffff)) < 3.0);

        let mut pass_raw = crate::web::presentation::fixture_palette();
        pass_raw["light"]["surface"] = "#ffffff".into();
        pass_raw["light"]["pickerStyle"] = "outlined".into();
        pass_raw["light"]["pickerBackground"] = "#ffffff".into();
        pass_raw["light"]["pickerHoverBackground"] = "#ffffff".into();
        pass_raw["light"]["pickerText"] = "#767676".into();
        pass_raw["light"]["pickerBorder"] = "#949494".into();
        let pass_palette: BrandColors = serde_json::from_value(pass_raw.clone()).unwrap();
        assert!(pass_palette.blocking_picker_failures().is_empty());

        let mut fail_text = pass_raw.clone();
        fail_text["light"]["pickerText"] = "#777777".into();
        let fail_text_palette: BrandColors = serde_json::from_value(fail_text).unwrap();
        assert_eq!(fail_text_palette.blocking_picker_failures().len(), 4);

        let mut fail_border = pass_raw;
        fail_border["light"]["pickerBorder"] = "#959595".into();
        let fail_border_palette: BrandColors = serde_json::from_value(fail_border).unwrap();
        assert_eq!(fail_border_palette.blocking_picker_failures().len(), 2);
    }

    #[test]
    fn prop_legacy_picker_always_meets_wcag_and_omits_identifier_fg() {
        fn property(theme: ArbTheme) -> bool {
            let t = theme.0;
            if t.has_picker_options() {
                return false;
            }
            let mut failures = Vec::new();
            t.blocking_picker_failures("light", &mut failures);
            if !failures.is_empty() {
                return false;
            }
            let picker = t.picker_options();
            picker.normal.identifier_foreground.is_none()
                && picker.hover.identifier_foreground.is_none()
                && picker.normal.foreground.contrast(picker.normal.background) >= 4.5
                && picker.hover.foreground.contrast(picker.hover.background) >= 4.5
                && picker.normal.border.contrast(t.surface) >= 3.0
                && picker.hover.border.contrast(t.surface) >= 3.0
                && picker.focus.contrast(t.surface) >= 3.0
        }
        QuickCheck::new()
            .tests(250)
            .quickcheck(property as fn(ArbTheme) -> bool);
    }

    #[test]
    fn prop_opted_in_picker_soundness_and_blocking_invariants() {
        fn property(light: ArbOptedInTheme, dark: ArbTheme) -> bool {
            let palette = BrandColors {
                light: light.0,
                dark: dark.0,
            };
            let blocking = palette.blocking_picker_failures();
            let picker = palette.light.picker_options();
            if picker.normal.identifier_foreground.is_none()
                || picker.hover.identifier_foreground.is_none()
            {
                return false;
            }
            if blocking.is_empty() {
                for state in [picker.normal, picker.hover] {
                    if state.foreground.contrast(state.background) < 4.5 {
                        return false;
                    }
                    if state
                        .effective_identifier_foreground()
                        .contrast(state.background)
                        < 4.5
                    {
                        return false;
                    }
                    if state.border.contrast(palette.light.surface) < 3.0 {
                        return false;
                    }
                }
                picker.focus.contrast(palette.light.surface) >= 3.0
            } else {
                if palette.review().is_some() {
                    return false;
                }
                let Ok(err) = palette
                    .reviewed_stylesheet(Some("forged"))
                    .map_err(Ok::<_, ()>)
                    .unwrap_err()
                else {
                    return false;
                };
                let Some(pairs) = err["pairs"].as_array() else {
                    return false;
                };
                !pairs.is_empty()
                    && blocking
                        .iter()
                        .all(|f| !f.acknowledgeable && f.measured_ratio < f.required_ratio)
                    && pairs.iter().all(|p| p["acknowledgeable"] == false)
            }
        }
        QuickCheck::new()
            .tests(250)
            .quickcheck(property as fn(ArbOptedInTheme, ArbTheme) -> bool);
    }

    #[test]
    fn prop_canonical_serialization_round_trip_preserves_picker_presence() {
        fn property(theme: ArbOptedInTheme) -> bool {
            let t = theme.0;
            let json1 = serde_json::to_value(&t).unwrap();
            let decoded: Theme = serde_json::from_value(json1.clone()).unwrap();
            let json2 = serde_json::to_value(&decoded).unwrap();
            json1 == json2
                && (t.picker_style == decoded.picker_style)
                && (t.picker_background == decoded.picker_background)
                && (t.picker_hover_background == decoded.picker_hover_background)
                && (t.picker_text == decoded.picker_text)
                && (t.picker_border == decoded.picker_border)
        }
        QuickCheck::new()
            .tests(200)
            .quickcheck(property as fn(ArbOptedInTheme) -> bool);
    }
}
