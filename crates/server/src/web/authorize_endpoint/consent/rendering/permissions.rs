use crate::web::presentation::{escape, text, Messages};

/// Show resource-specific keys verbatim unless this grant targets the issuer's
/// UserInfo endpoint. A hosted invitation has its own refresh-token disclosure.
pub(super) fn list(
    messages: &Messages,
    scopes: &str,
    userinfo_grant: bool,
    hosted: bool,
) -> String {
    render(scopes.split(' ').filter(|key| !key.is_empty()).map(|key| {
        let description = match key {
            "openid" => Some(messages.permission_openid),
            "profile" if userinfo_grant => Some(messages.permission_profile),
            "email" if userinfo_grant => Some(messages.permission_email),
            "address" if userinfo_grant => Some(messages.permission_address),
            "phone" if userinfo_grant => Some(messages.permission_phone),
            "offline_access" if !hosted => Some(messages.offline_notice),
            _ => None,
        };
        (key, description)
    }))
}

pub(super) fn organization(
    messages: &Messages,
    privileges: &[String],
    issuer_management_target: bool,
) -> String {
    use crate::organizations::delegation::MANAGE_MEMBERS;
    use crate::web::organization_resource::{members::READ_MEMBERS, READ_CONTEXT};

    render(privileges.iter().map(|key| {
        let description = match (issuer_management_target, key.as_str()) {
            (true, READ_CONTEXT) => Some(messages.permission_organization_context),
            (true, READ_MEMBERS) => Some(messages.permission_members_read),
            (true, MANAGE_MEMBERS) => Some(messages.permission_members_manage),
            _ => None,
        };
        (key.as_str(), description)
    }))
}

fn render<'a>(permissions: impl Iterator<Item = (&'a str, Option<&'a str>)>) -> String {
    let mut items = String::new();
    for (key, description) in permissions {
        items.push_str("<li><bdi><code>");
        items.push_str(&escape(key));
        items.push_str("</code></bdi>");
        if let Some(message) = description {
            items.push(' ');
            items.push_str(&text(message));
        }
        items.push_str("</li>");
    }
    if items.is_empty() {
        return items;
    }
    format!("<ul class=\"permissions\">{items}</ul>")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::presentation::Locale;

    #[test]
    fn userinfo_claims_and_unmapped_keys_remain_distinct_in_both_languages() {
        for locale in [Locale::En, Locale::Ja] {
            let messages = locale.messages();
            let scopes = "openid profile email address phone reports&stats";
            let userinfo = list(messages, scopes, true, false);
            let other_resource = list(messages, scopes, false, false);
            for (key, meaning) in [
                ("profile", messages.permission_profile),
                ("email", messages.permission_email),
                ("address", messages.permission_address),
                ("phone", messages.permission_phone),
            ] {
                assert!(userinfo.contains(&format!(">{key}</code></bdi> {meaning}</li>")));
                assert!(other_resource.contains(&format!(">{key}</code></bdi></li>")));
                assert!(!other_resource.contains(meaning));
            }
            for html in [userinfo, other_resource] {
                assert!(html.contains(messages.permission_openid));
                assert!(html.contains(">reports&amp;stats</code></bdi></li>"));
            }
        }
    }

    #[test]
    fn hosted_invitation_keeps_its_own_offline_access_disclosure() {
        let messages = Locale::Ja.messages();
        let ordinary = list(messages, "offline_access", false, false);
        let hosted = list(messages, "offline_access", true, true);
        assert!(ordinary.contains(messages.offline_notice));
        assert!(hosted.contains(">offline_access</code></bdi></li>"));
        assert!(!hosted.contains(messages.offline_notice));
        assert!(list(messages, "", false, false).is_empty());
    }
}
