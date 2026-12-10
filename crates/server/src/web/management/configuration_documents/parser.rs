mod key_store;
mod policy;
mod scope;

use super::super::configuration_federation::{
    federation_configuration_audit_snapshot, validate_configuration_document_federation,
    validate_federation_policy_for_environment,
};
use super::super::error_response;
use super::{
    validate_patched_policy, ActivatedEnvironmentConfiguration, EnvironmentConfigurationState,
};
use axum::{http::StatusCode, response::Response};

use crate::runtime_configuration::parse_configuration_document_v1;
use key_store::parse_configuration_key_store;
pub(in crate::web::management) use policy::{
    load_policy_from_configuration_snapshot, parse_configuration_policy_document,
    require_configuration_policy_for_request,
};
pub(in crate::web::management) use scope::parse_configuration_scope_allowlist;

fn parse_configuration_document_shape(
    configuration_document: &serde_json::Value,
    request_id: &str,
) -> Result<crate::runtime_configuration::ConfigurationDocumentV1, Response> {
    parse_configuration_document_v1(configuration_document).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "configurationDocument must be a strict schemaVersion=1 document",
            None,
            Some(request_id),
        )
    })
}

pub(in crate::web::management) fn validate_configuration_document_for_environment(
    configuration_document: &serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
    mismatch_message: &str,
) -> Result<(), Response> {
    validate_with_palette(
        configuration_document,
        issuer_host,
        issuer_url,
        request_id,
        mismatch_message,
        None,
    )
}

pub(in crate::web::management) fn validate_with_palette(
    configuration_document: &serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
    mismatch_message: &str,
    reviewed_palette: Option<&str>,
) -> Result<(), Response> {
    let document = parse_configuration_document_shape(configuration_document, request_id)?;
    if let Some(route) = &document.environment_notification_delivery {
        route.validate().map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "configurationDocument.environmentNotificationDelivery is invalid",
                None,
                Some(request_id),
            )
        })?;
    }
    if let Some(recovery) = &document.password_recovery {
        recovery.validate(&document.policy).map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "configurationDocument.passwordRecovery is invalid",
                None,
                Some(request_id),
            )
        })?;
    }
    if let Some(contact) = &document.contact_verification {
        contact.validate(&document.policy).map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "configurationDocument.contactVerification is invalid",
                None,
                Some(request_id),
            )
        })?;
    }
    if let Some(mapping) = &document.attribute_mapping {
        mapping.validate().map_err(|_| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "configurationDocument.attributeMapping is invalid",
                None,
                Some(request_id),
            )
        })?;
    }
    crate::runtime_configuration::PresentationDocument::reviewed_settings(
        document.presentation.as_ref(),
        reviewed_palette,
    )
    .map_err(|error| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            error.message(),
            error.details(),
            Some(request_id),
        )
    })?;
    if document.schema_version != 1
        || document.issuer_host != issuer_host
        || document.issuer_url != issuer_url
    {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            mismatch_message,
            None,
            Some(request_id),
        ));
    }

    let policy = parse_configuration_policy_document(configuration_document, request_id)?;
    validate_patched_policy(&policy, request_id)?;
    validate_federation_policy_for_environment(&policy, issuer_url, request_id)?;
    let _ = parse_configuration_scope_allowlist(configuration_document, request_id)?;
    let _ = parse_configuration_key_store(configuration_document, request_id)?;
    validate_configuration_document_federation(configuration_document, request_id)
}

pub(in crate::web::management) fn palette_review(
    document: &serde_json::Value,
    request_id: &str,
) -> Result<Option<crate::web::presentation::PaletteReview>, Response> {
    let parsed = parse_configuration_document_shape(document, request_id)?;
    Ok(parsed
        .presentation
        .and_then(|presentation| presentation.colors)
        .and_then(|palette| palette.review()))
}

pub(in crate::web::management) fn validate_palette_preview_draft(
    document: &serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
) -> Result<(), Response> {
    let review = palette_review(document, request_id)?;
    validate_with_palette(
        document,
        issuer_host,
        issuer_url,
        request_id,
        "configurationDocument must match schemaVersion=1 and the environment issuer fields",
        review.as_ref().map(|item| item.fingerprint.as_str()),
    )
}

pub(in crate::web::management) fn require_configuration_owner(
    raw: &serde_json::Value,
    environment_id: uuid::Uuid,
    request_id: &str,
) -> Result<(), Response> {
    if let Some(owner) = raw.pointer("/environmentNotificationDelivery/environmentId") {
        if owner
            .as_str()
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            != Some(environment_id)
        {
            return Err(error_response(
                StatusCode::BAD_REQUEST, "invalid_request",
                "configurationDocument.environmentNotificationDelivery.environmentId must match the Environment",
                None, Some(request_id),
            ));
        }
    }
    crate::runtime_configuration::validate_identity_policy_owners(raw, environment_id).map_err(
        |message| {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                message,
                None,
                Some(request_id),
            )
        },
    )
}

pub(in crate::web::management) fn validate_configuration_version_document(
    configuration_document: &serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
) -> Result<(), Response> {
    validate_configuration_document_for_environment(
        configuration_document,
        issuer_host,
        issuer_url,
        request_id,
        "configurationDocument must match schemaVersion=1 and the environment issuer fields",
    )
}

pub(in crate::web::management) fn parse_activated_environment_configuration(
    configuration_document: serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
) -> Result<ActivatedEnvironmentConfiguration, Response> {
    parse_reviewed_environment_configuration(
        configuration_document,
        issuer_host,
        issuer_url,
        request_id,
        None,
    )
}

pub(in crate::web::management) fn parse_reviewed_environment_configuration(
    configuration_document: serde_json::Value,
    issuer_host: &str,
    issuer_url: &str,
    request_id: &str,
    reviewed_palette: Option<&str>,
) -> Result<ActivatedEnvironmentConfiguration, Response> {
    validate_with_palette(
        &configuration_document,
        issuer_host,
        issuer_url,
        request_id,
        "configurationDocument issuer fields did not match the environment",
        reviewed_palette,
    )?;
    let policy = parse_configuration_policy_document(&configuration_document, request_id)?;
    validate_patched_policy(&policy, request_id)?;
    validate_federation_policy_for_environment(&policy, issuer_url, request_id)?;
    let scope_allowlist = parse_configuration_scope_allowlist(&configuration_document, request_id)?;
    let (key_store_type, key_store_configuration, key_store_redacted) =
        parse_configuration_key_store(&configuration_document, request_id)?;
    let audit_snapshot = federation_configuration_audit_snapshot(&configuration_document);

    Ok(ActivatedEnvironmentConfiguration {
        configuration_document,
        state: EnvironmentConfigurationState {
            policy,
            scope_allowlist,
            key_store_type,
            key_store_configuration,
            key_store_redacted,
        },
        audit_snapshot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(presentation: Option<serde_json::Value>) -> serde_json::Value {
        let mut document = serde_json::json!({
            "schemaVersion": 1,
            "issuerHost": "auth.example.com",
            "issuerUrl": "https://auth.example.com",
            "policy": super::super::default_policy_document(),
            "scopeAllowlist": ["openid", "profile"],
            "keyStore": {"type": "databaseEncrypted", "configuration": {}, "redacted": true},
        });
        if let Some(presentation) = presentation {
            document["presentation"] = presentation;
        }
        document
    }

    fn validate(document: &serde_json::Value) -> Result<(), Response> {
        validate_configuration_version_document(
            document,
            "auth.example.com",
            "https://auth.example.com",
            "request-1",
        )
    }

    #[test]
    fn presentation_is_optional_and_validated_before_activation() {
        assert!(validate(&document(None)).is_ok());
        assert!(validate(&document(Some(
            serde_json::json!({"serviceName": "Example School", "defaultLocale": "ja", "hideProviderAttribution": true})
        )))
        .is_ok());
        assert!(validate(&document(Some(
            serde_json::json!({"serviceName": "é".repeat(64)})
        )))
        .is_ok());
        for invalid in [
            serde_json::json!({"hideProviderAttribution": "false"}),
            serde_json::json!({"headingTypeface": "url(https://fonts.example.invalid)"}),
            serde_json::json!({"defaultLocale": "fr"}),
            serde_json::json!({"serviceName": "é".repeat(65)}),
            serde_json::json!({"serviceName": "Cafe\u{301}"}),
            serde_json::json!({"serviceName": "\u{e0061}"}),
            serde_json::json!({"serviceName": "Example\n"}),
            serde_json::json!({"serviceName": "Example", "logoUrl": "https://x.test/l.svg"}),
        ] {
            let response = validate(&document(Some(invalid.clone())))
                .expect_err("invalid presentation must be refused");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
        }
    }

    #[test]
    fn validated_configuration_renders_corrected_alert_borders_on_hosted_login() {
        let mut palette = crate::web::presentation::fixture_palette();
        for (scheme, surface, ink, on_primary) in [
            ("light", "#969696", "#000000", "#ffffff"),
            ("dark", "#666666", "#ffffff", "#000000"),
        ] {
            for role in [
                "primary",
                "primaryHover",
                "link",
                "focus",
                "bodyText",
                "headingText",
            ] {
                palette[scheme][role] = ink.into();
            }
            for role in ["page", "surface", "border"] {
                palette[scheme][role] = surface.into();
            }
            palette[scheme]["onPrimary"] = on_primary.into();
        }
        let config = document(Some(serde_json::json!({"colors": palette})));
        validate(&config).unwrap();
        let parsed = parse_configuration_document_shape(&config, "request-1").unwrap();
        let settings = crate::runtime_configuration::PresentationDocument::settings(
            parsed.presentation.as_ref(),
        )
        .unwrap();
        let html = crate::web::form_helpers::render_local_login_form(
            settings.for_request(None, None),
            None,
            None,
            "csrf",
            Some(crate::web::presentation::LocalMessage::SignInFailed),
        );
        assert!(html.contains(r#"role="alert" data-message-id="local_sign_in_failed""#));
        let (light, dark) = html
            .rsplit_once("@media (prefers-color-scheme: dark)")
            .unwrap();
        assert!(light.contains("--alert-outline:1px solid #000000"));
        assert!(dark.contains("--alert-outline:1px solid #ffffff"));
    }

    #[tokio::test]
    async fn contrast_errors_name_the_scheme_roles_and_unrounded_ratios() {
        let mut palette = crate::web::presentation::fixture_palette();
        assert!(validate(&document(Some(serde_json::json!({
            "colors": palette, "headingTypeface": "serif"
        }))))
        .is_ok());

        palette["light"]["primary"] = "#5CA6B6".into();
        palette["light"]["primaryHover"] = "#f5f5f5".into();
        palette["light"]["focus"] = palette["light"]["surface"].clone();
        palette["dark"]["link"] = palette["dark"]["surface"].clone();
        let response = validate(&document(Some(serde_json::json!({"colors": palette}))))
            .expect_err("contrast fails independently in both schemes");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let actions = &error["details"]["primaryActions"];
        assert_eq!(
            actions["light"],
            serde_json::json!({
                "configuredForeground": "#ffffff",
                "normal": {"background": "#5ca6b6", "foreground": "#ffffff", "border": "#000000"},
                "hover": {"background": "#f5f5f5", "foreground": "#000000", "border": "#000000"},
                "focus": "#000000"
            })
        );
        assert_eq!(actions["dark"]["normal"]["foreground"], "#102428");
        assert_eq!(actions["dark"]["normal"]["border"], "#94d1dc");
        assert_eq!(actions["dark"]["focus"], "#a4dae2");
        let choices = &error["details"]["pickerOptions"];
        assert_eq!(choices["light"]["normal"]["background"], "#5ca6b6");
        assert_eq!(choices["light"]["normal"]["foreground"], "#000000");
        assert_eq!(choices["light"]["hover"]["foreground"], "#000000");
        assert_eq!(choices["dark"]["normal"]["foreground"], "#102428");
        let secondary = &error["details"]["secondaryActions"];
        assert_eq!(secondary["light"]["normal"]["background"], "#ffffff");
        assert_eq!(secondary["light"]["normal"]["foreground"], "#132b30");
        assert_eq!(secondary["dark"]["hover"]["foreground"], "#f1faf9");
        let disclosure = &error["details"]["decisionInformation"];
        assert_eq!(disclosure["light"]["text"], "#132b30");
        assert_eq!(disclosure["dark"]["link"], "#ffffff");
        let notice = &error["details"]["errorNotice"];
        assert_eq!(notice["light"]["foreground"], "#ce2c31");
        assert_eq!(notice["dark"]["background"], "#3b1219");
        let pairs = error["details"]["pairs"].as_array().unwrap();
        let light = pairs
            .iter()
            .find(|p| {
                p["scheme"] == "light"
                    && p["foreground"] == "onPrimary"
                    && p["background"] == "primary"
            })
            .unwrap();
        assert!((2.76..2.78).contains(&light["measuredRatio"].as_f64().unwrap()));
        assert_eq!(light["requiredRatio"], 4.5);
        assert!(pairs.iter().any(|p| p["scheme"] == "light"
            && p["foreground"] == "focus"
            && p["background"] == "surface"
            && p["measuredRatio"] == 1.0));
        assert!(pairs.iter().any(|p| p["scheme"] == "dark"
            && p["foreground"] == "link"
            && p["background"] == "surface"
            && p["measuredRatio"] == 1.0));
    }

    #[tokio::test]
    async fn sign_in_field_preview_keeps_the_surface_and_reports_each_boundary() {
        let mut palette = crate::web::presentation::fixture_palette();
        for scheme in ["light", "dark"] {
            for role in ["surface", "bodyText", "border", "focus"] {
                palette[scheme][role] = "#767676".into();
            }
        }
        // Retain an eligible hover border in the dark scheme.
        palette["dark"]["bodyText"] = "#f5f5f7".into();
        let response = validate(&document(Some(serde_json::json!({"colors": palette}))))
            .expect_err("a low-contrast palette returns a preview");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let fields = &error["details"]["signInFields"];
        assert_eq!(
            fields["light"],
            serde_json::json!({
                "background": "#767676", "foreground": "#000000", "border": "#000000",
                "hoverBorder": "#000000", "focus": "#000000"
            })
        );
        assert_eq!(
            fields["dark"],
            serde_json::json!({
                "background": "#767676", "foreground": "#000000", "border": "#f5f5f7",
                "hoverBorder": "#e2e2e4", "focus": "#000000"
            })
        );
    }

    #[test]
    fn theme_values_and_both_schemes_are_strict() {
        for value in ["#123", "#12345678", "transparent", "var(--fg)", "#abcdef;"] {
            let mut colors = crate::web::presentation::fixture_palette();
            colors["light"]["border"] = value.into();
            assert!(validate(&document(Some(serde_json::json!({"colors":colors})))).is_err());
        }
        let mut colors = crate::web::presentation::fixture_palette();
        colors.as_object_mut().unwrap().remove("dark");
        assert!(validate(&document(Some(serde_json::json!({"colors":colors})))).is_err());
    }

    #[tokio::test]
    async fn preview_palette_warnings_blocks_unreadable_opted_in_picker_with_all_previews() {
        let mut palette = crate::web::presentation::fixture_palette();
        palette["light"]["primary"] = "#76B4C4".into(); // ordinary warning
        palette["light"]["pickerStyle"] = "outlined".into();
        palette["light"]["pickerBackground"] = "#102428".into();
        palette["light"]["pickerText"] = "#ffffff".into();
        // Unmodified light hover fill fails 4.5:1 for white pickerText on hover.
        let config = document(Some(serde_json::json!({"colors": palette})));
        let response = validate_palette_preview_draft(
            &config,
            "auth.example.com",
            "https://auth.example.com",
            "request-1",
        )
        .expect_err("blocking picker error must not pass previewPaletteWarnings");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error["errorCode"], "invalid_request");
        assert_eq!(error["details"]["field"], "presentation.colors");
        for preview in [
            "primaryActions",
            "pickerOptions",
            "secondaryActions",
            "signInFields",
            "decisionInformation",
            "errorNotice",
        ] {
            assert!(error["details"].get(preview).is_some(), "missing {preview}");
        }
        let pairs = error["details"]["pairs"].as_array().unwrap();
        assert_eq!(pairs.len(), 2);
        assert!(pairs.iter().all(|p| p["acknowledgeable"] == false
            && p["state"] == "hover"
            && p["background"] == "pickerHoverBackground"));

        // Explicit null for any picker field is rejected with HTTP 400.
        for field in [
            "pickerStyle",
            "pickerBackground",
            "pickerHoverBackground",
            "pickerText",
            "pickerBorder",
        ] {
            let mut raw = crate::web::presentation::fixture_palette();
            raw["light"][field] = serde_json::Value::Null;
            let resp = validate(&document(Some(serde_json::json!({"colors": raw}))))
                .expect_err("explicit null picker field must be rejected");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{field}");
        }

        // Valid outlined picker with ordinary primary warning passes preview staging with v2 receipt.
        let mut valid_outlined = crate::web::presentation::fixture_palette();
        valid_outlined["light"]["primary"] = "#76B4C4".into();
        valid_outlined["light"]["pickerStyle"] = "outlined".into();
        let outlined_config = document(Some(serde_json::json!({"colors": valid_outlined})));
        assert!(validate_palette_preview_draft(
            &outlined_config,
            "auth.example.com",
            "https://auth.example.com",
            "request-1",
        )
        .is_ok());
        let review = palette_review(&outlined_config, "request-1")
            .unwrap()
            .expect("ordinary primary warning must produce review");
        assert!(review.diagnostics["pickerOptions"]["light"]["normal"]
            .get("identifierForeground")
            .is_some());
        assert!(review.diagnostics["pickerOptions"]["dark"]["normal"]
            .get("identifierForeground")
            .is_none());
    }
}
