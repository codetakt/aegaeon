//! Plain HTML TOTP forms. Authorization, pending secrets and response headers
//! belong to the HTTP boundary; only enrollment pages receive a setup key.
use crate::local_credentials::factors::SeedAlgorithm;
use crate::web::presentation::{escape, LocalMessage, Messages, Page, Presentation};

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Rotate,
    Revoke,
}

#[derive(Clone, Copy)]
pub(super) enum Screen<'a> {
    Begin,
    SignIn,
    Enroll {
        seed_base32: &'a str,
        algorithm: SeedAlgorithm,
    },
    RotateConfirm {
        seed_base32: &'a str,
        algorithm: SeedAlgorithm,
    },
    Manage {
        enrolled: bool,
        sha1_allowed: bool,
    },
}

pub(super) fn render(
    presentation: Presentation<'_>,
    screen: Screen<'_>,
    csrf: &str,
    message: Option<LocalMessage>,
) -> String {
    let m = presentation.messages();
    let (title, body) = match screen {
        Screen::Begin => (m.totp_begin_heading, begin(m, csrf)),
        Screen::SignIn => (
            m.totp_sign_in_heading,
            format!(
                "<p>{}</p>{}",
                escape(m.totp_sign_in_intro),
                code_form(m, csrf, "signin", "/auth/totp/verify", m.totp_verify, None)
            ),
        ),
        Screen::Enroll {
            seed_base32,
            algorithm,
        } => (
            m.totp_enroll_heading,
            enrollment(m, csrf, seed_base32, algorithm, false),
        ),
        Screen::RotateConfirm {
            seed_base32,
            algorithm,
        } => (
            m.totp_rotate_heading,
            enrollment(m, csrf, seed_base32, algorithm, true),
        ),
        Screen::Manage {
            enrolled,
            sha1_allowed,
        } => (
            m.totp_manage_heading,
            manage(m, csrf, enrolled, sha1_allowed),
        ),
    };
    let notice = message.map_or_else(String::new, |message| {
        format!(
            "<p class=\"error\" role=\"alert\" data-message-id=\"{}\">{}</p>",
            escape(message.id()),
            escape(message.text(m))
        )
    });
    let main = format!(
        "<div class=\"local-login\"><h1>{}</h1>{notice}{body}</div>",
        escape(title)
    );
    Page::new(presentation, title, &main).render()
}

fn csrf_field(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">",
        escape(csrf)
    )
}

fn begin(m: &Messages, csrf: &str) -> String {
    format!(
        r#"<p>{intro}</p>
<form method="post" action="/auth/totp/start">
{csrf}
<label for="totp-identifier">{identifier}</label>
<input id="totp-identifier" name="identifier" autocomplete="username" autocapitalize="none" spellcheck="false" required>
<label for="totp-password">{password}</label>
<input id="totp-password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">{submit}</button>
</form>"#,
        intro = escape(m.totp_begin_intro),
        csrf = csrf_field(csrf),
        identifier = escape(m.identifier_label),
        password = escape(m.password_label),
        submit = escape(m.totp_begin_submit),
    )
}

fn code_form(
    m: &Messages,
    csrf: &str,
    prefix: &'static str,
    action: &'static str,
    submit: &str,
    algorithms: Option<bool>,
) -> String {
    let algorithm = algorithms.map_or_else(String::new, |allowed| {
        algorithm_selection(m, prefix, allowed)
    });
    format!(
        r#"<form method="post" action="{action}">
{csrf}
{algorithm}
<label for="totp-{prefix}-code">{label}</label>
<input id="totp-{prefix}-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{{6}}" minlength="6" maxlength="6" autocomplete="one-time-code" aria-describedby="totp-{prefix}-hint" required>
<p id="totp-{prefix}-hint">{hint}</p>
<button type="submit">{submit}</button>
</form>"#,
        csrf = csrf_field(csrf),
        label = escape(m.totp_code_label),
        hint = escape(m.totp_code_hint),
        submit = escape(submit),
    )
}

fn algorithm_selection(m: &Messages, prefix: &'static str, sha1_allowed: bool) -> String {
    let compatibility = if sha1_allowed {
        format!(
            "<option value=\"SHA1\">HMAC-SHA-1 ({})</option>",
            escape(m.totp_algorithm_compatibility)
        )
    } else {
        String::new()
    };
    format!(
        "<label for=\"totp-{prefix}-algorithm\">{}</label><select id=\"totp-{prefix}-algorithm\" name=\"algorithm\" aria-describedby=\"totp-{prefix}-algorithm-hint\"><option value=\"SHA256\" selected>HMAC-SHA-256</option>{compatibility}</select><p id=\"totp-{prefix}-algorithm-hint\">{}</p>",
        escape(m.totp_algorithm_label), escape(m.totp_algorithm_help),
    )
}

fn enrollment(
    m: &Messages,
    csrf: &str,
    seed: &str,
    algorithm: SeedAlgorithm,
    rotating: bool,
) -> String {
    let algorithm = match algorithm {
        SeedAlgorithm::Sha256 => "HMAC-SHA-256",
        SeedAlgorithm::Sha1 => "HMAC-SHA-1",
    };
    let wait = if rotating {
        format!("<p>{}</p>", escape(m.totp_wait_for_next))
    } else {
        String::new()
    };
    format!(
        "<p>{}</p><dl><dt>{}</dt><dd>{algorithm}</dd><dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd></dl>{wait}{}<p><a href=\"/auth/totp\">{}</a></p>",
        escape(m.totp_seed_help),
        escape(m.totp_algorithm_label),
        escape(m.totp_seed_label),
        escape(seed),
        code_form(m, csrf, "confirm", "/auth/totp/confirm", m.totp_confirm, None),
        escape(m.totp_manage_link),
    )
}

fn fresh_proof(
    m: &Messages,
    csrf: &str,
    operation: Operation,
    prefix: &'static str,
    sha1_allowed: bool,
) -> String {
    let (warning, action, submit) = match operation {
        Operation::Rotate => (
            m.totp_rotate_warning,
            "/auth/totp/rotate",
            m.totp_rotate_start,
        ),
        Operation::Revoke => (m.totp_revoke_warning, "/auth/totp/revoke", m.totp_revoke),
    };
    format!(
        "<p>{}</p>{}",
        escape(warning),
        code_form(
            m,
            csrf,
            prefix,
            action,
            submit,
            matches!(operation, Operation::Rotate).then_some(sha1_allowed)
        )
    )
}

fn manage(m: &Messages, csrf: &str, enrolled: bool, sha1_allowed: bool) -> String {
    let status = if enrolled { m.totp_active } else { m.totp_none };
    let action = if enrolled {
        format!(
            "<section aria-labelledby=\"totp-rotate-title\"><h2 id=\"totp-rotate-title\">{}</h2>{}</section><section aria-labelledby=\"totp-revoke-title\"><h2 id=\"totp-revoke-title\">{}</h2>{}</section>",
            escape(m.totp_rotate_start),
            fresh_proof(m, csrf, Operation::Rotate, "rotate", sha1_allowed),
            escape(m.totp_revoke),
            fresh_proof(m, csrf, Operation::Revoke, "revoke", false),
        )
    } else {
        format!(
            "<form method=\"post\" action=\"/auth/totp/enroll\">{}{}<button type=\"submit\">{}</button></form>",
            csrf_field(csrf),
            algorithm_selection(m, "enroll", sha1_allowed),
            escape(m.totp_enroll_start)
        )
    };
    format!(
        "<p>{}</p><p role=\"status\">{}</p>{action}",
        escape(m.totp_manage_intro),
        escape(status)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::presentation::Locale;

    #[test]
    fn totp_pages_are_plain_forms_with_fixed_actions_and_csrf() {
        for screen in [
            Screen::Begin,
            Screen::SignIn,
            Screen::Enroll {
                seed_base32: "SETUPKEY",
                algorithm: SeedAlgorithm::Sha256,
            },
            Screen::RotateConfirm {
                seed_base32: "REPLACEMENTKEY",
                algorithm: SeedAlgorithm::Sha1,
            },
            Screen::Manage {
                enrolled: false,
                sha1_allowed: false,
            },
            Screen::Manage {
                enrolled: true,
                sha1_allowed: false,
            },
        ] {
            for locale in [Locale::En, Locale::Ja] {
                let html = render(
                    Presentation {
                        locale,
                        ..Presentation::DEFAULT
                    },
                    screen,
                    "owned-csrf-token",
                    None,
                );
                assert!(html.contains("<form method=\"post\" action=\"/auth/totp/"));
                assert!(html.contains("name=\"csrf_token\" value=\"owned-csrf-token\""));
                assert!(!html.contains("<script") && !html.contains("javascript:"));
                assert!(!html.contains(" onclick=") && !html.contains(" onsubmit="));
                assert!(!html.contains("name=\"seed\"") && !html.contains("otpauth:"));
                assert!(html.contains(&format!("<html lang=\"{}\">", locale.tag())));
            }
        }
    }

    #[test]
    fn totp_setup_displays_only_the_pinned_algorithm_and_escapes_secrets_and_form_values() {
        let html = render(
            Presentation {
                service_name: Some("Service <literal>"),
                ..Presentation::DEFAULT
            },
            Screen::Enroll {
                seed_base32: "key<&\"'value",
                algorithm: SeedAlgorithm::Sha256,
            },
            "csrf<&\"'value",
            Some(LocalMessage::TotpInvalidCode),
        );
        assert!(html.contains("Service &lt;literal&gt;"));
        assert!(html.contains("<code dir=\"ltr\">key&lt;&amp;&quot;&#39;value</code>"));
        assert!(html.contains("value=\"csrf&lt;&amp;&quot;&#39;value\""));
        assert!(html.contains("HMAC-SHA-256") && !html.contains("HMAC-SHA-1"));
        assert!(html.contains("role=\"alert\" data-message-id=\"totp_invalid_code\""));
        assert!(!html.contains("name=\"algorithm\"") && !html.contains("name=\"seed\""));
    }

    #[test]
    fn totp_management_requires_distinct_code_fields_for_rotation_and_revocation() {
        let html = render(
            Presentation::DEFAULT,
            Screen::Manage {
                enrolled: true,
                sha1_allowed: false,
            },
            "csrf",
            None,
        );
        for prefix in ["rotate", "revoke"] {
            assert!(html.contains(&format!("action=\"/auth/totp/{prefix}\"")));
            assert!(html.contains(&format!("for=\"totp-{prefix}-code\"")));
            assert!(html.contains(&format!("id=\"totp-{prefix}-code\" name=\"code\"")));
            assert!(html.contains(&format!("aria-describedby=\"totp-{prefix}-hint\"")));
        }
        assert_eq!(html.matches("autocomplete=\"one-time-code\"").count(), 2);
        assert_eq!(html.matches("pattern=\"[0-9]{6}\"").count(), 2);
        assert!(!html.contains("name=\"password\"") && !html.contains("<code"));
        let begin = render(Presentation::DEFAULT, Screen::Begin, "csrf", None);
        assert!(begin.contains("action=\"/auth/totp/start\""));
        assert!(begin.contains("name=\"identifier\""));
        assert!(begin.contains("name=\"password\" type=\"password\""));
    }
    #[test]
    fn totp_algorithm_choice_defaults_to_sha256_and_hides_unavailable_compatibility() {
        for enrolled in [false, true] {
            for sha1_allowed in [false, true] {
                let html = render(
                    Presentation::DEFAULT,
                    Screen::Manage {
                        enrolled,
                        sha1_allowed,
                    },
                    "csrf",
                    None,
                );
                assert_eq!(html.matches("name=\"algorithm\"").count(), 1);
                assert!(html.contains("<option value=\"SHA256\" selected>HMAC-SHA-256</option>"));
                assert_eq!(html.contains("<option value=\"SHA1\">"), sha1_allowed);
                let prefix = if enrolled { "rotate" } else { "enroll" };
                assert!(html.contains(&format!("for=\"totp-{prefix}-algorithm\"")));
                assert!(html.contains(&format!(
                    "aria-describedby=\"totp-{prefix}-algorithm-hint\""
                )));
            }
        }
    }
}
