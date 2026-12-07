use super::{BrandColors, Rgb, Theme};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SignInFields {
    background: Rgb,
    pub(super) foreground: Rgb,
    pub(super) border: Rgb,
    pub(super) hover_border: Rgb,
    pub(super) focus: Rgb,
}

impl Theme {
    pub(super) fn sign_in_fields(&self) -> SignInFields {
        SignInFields {
            background: self.surface,
            foreground: self.body_text.legible_on(self.surface, 4.5),
            border: self.control_border().legible_on(self.surface, 3.0),
            hover_border: self.muted_text().legible_on(self.surface, 3.0),
            focus: self.focus.legible_on(self.surface, 3.0),
        }
    }
}

impl BrandColors {
    pub(in crate::web::presentation) fn sign_in_field_preview(&self) -> serde_json::Value {
        serde_json::json!({"light": self.light.sign_in_fields(), "dark": self.dark.sign_in_fields()})
    }
}
