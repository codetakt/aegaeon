use super::{GrantKind, Request, Target};
use crate::organizations::{consent::GrantRequest, selection::SelectionRequest};
use serde_json::Value;
use std::collections::BTreeSet;
use url::{Host, Url};

pub(crate) fn web_callback(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host() {
        Some(Host::Domain(host)) => {
            let name = host.trim_end_matches('.');
            !name.is_empty() && name != "localhost" && !name.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => !ip.is_loopback() && !ip.is_unspecified(),
        Some(Host::Ipv6(ip)) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && ip
                    .to_ipv4_mapped()
                    .is_none_or(|v| !v.is_loopback() && !v.is_unspecified())
        }
        None => false,
    }
}

pub(crate) fn qualifying_request(
    issuer: &str,
    response_type: &str,
    scope: Option<&str>,
    resource: Option<&str>,
    details: Option<&Value>,
) -> Option<Request> {
    let scopes: BTreeSet<String> = scope?.split(' ').map(str::to_owned).collect();
    if response_type != "code"
        || !scopes.contains("offline_access")
        || scopes
            .iter()
            .any(|v| !crate::oauth_scope::is_scope_token(v))
    {
        return None;
    }
    let userinfo = crate::resource_audience::userinfo(issuer);
    let default_resource = scopes.contains("openid").then_some(userinfo.as_str());
    let resource = resource.or(default_resource)?.to_owned();
    let upstream = crate::resource_audience::upstream_refresh(issuer);
    if resource == upstream {
        return None;
    }
    let (kind, audience, privileges) = match details {
        None if scopes.contains("openid") && resource == userinfo => {
            (GrantKind::OidcOffline, None, BTreeSet::new())
        }
        Some(value) => {
            let (locations, privileges) = if crate::organizations::selection::requested(value) {
                let selection = SelectionRequest::parse(value).ok()?;
                (selection.locations, selection.privileges)
            } else {
                let grant = GrantRequest::parse(value).ok()?;
                let [selected] = grant.organizations.as_slice() else {
                    return None;
                };
                if selected.administrative_access {
                    return None;
                }
                (grant.locations, selected.privileges.clone())
            };
            let [audience] = locations.as_slice() else {
                return None;
            };
            if audience == &upstream {
                return None;
            }
            if privileges.iter().any(|p| {
                p == "organization.members.manage" || p == "organization.invitations.issue"
            }) {
                return None;
            }
            (
                GrantKind::OrganizationOffline,
                Some(audience.clone()),
                privileges.into_iter().collect(),
            )
        }
        None => return None,
    };
    Some(Request {
        target: Target {
            kind,
            resource,
            audience,
        },
        scopes,
        privileges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn callbacks_are_https_web_addresses() {
        assert!(web_callback("https://app.example/callback"));
        for uri in [
            "http://app.example/callback",
            "native-app:/callback",
            "https://name:password@app.example/cb",
            "https://app.example/#fragment",
            "https://localhost./cb",
            "https://test.localhost/cb",
            "https://127.2.3.4/cb",
            "https://[::1]/cb",
            "https://[::ffff:127.0.0.1]/cb",
        ] {
            assert!(!web_callback(uri), "{uri}");
        }
    }

    #[test]
    fn one_ordinary_or_one_membership_target_can_qualify() {
        let issuer = "https://issuer.example";
        let resource = crate::resource_audience::userinfo(issuer);
        let request = |details: Option<&Value>| {
            qualifying_request(
                issuer,
                "code",
                Some("openid offline_access"),
                Some(&resource),
                details,
            )
        };
        let oidc = request(None).expect("ordinary offline consent");
        assert!(oidc.privileges.is_empty());
        assert_eq!(oidc.target.kind, GrantKind::OidcOffline);
        assert_eq!(oidc.target.resource, resource);
        assert!(qualifying_request(issuer, "code", Some("openid"), None, None).is_none());
        assert!(qualifying_request(
            issuer,
            "code",
            Some("openid offline_access"),
            Some("other"),
            None
        )
        .is_none());
        let mut rar = json!([{"type":crate::organizations::consent::GRANT_TYPE,"locations":["example-api"],
            "organizations":[{"identifier":"first","privileges":["read"]}]}]);
        assert!(qualifying_request(
            issuer,
            "code",
            Some("openid offline_access"),
            Some(&crate::resource_audience::upstream_refresh(issuer)),
            Some(&rar)
        )
        .is_none());
        let org = request(Some(&rar)).expect("single membership");
        assert_eq!(org.target.audience.as_deref(), Some("example-api"));
        assert_eq!(org.scopes.len(), 2);
        let mut upstream_target = rar.clone();
        upstream_target[0]["locations"] =
            json!([crate::resource_audience::upstream_refresh(issuer)]);
        assert!(request(Some(&upstream_target)).is_none());
        let one = rar[0]["organizations"][0].clone();
        rar[0]["organizations"] = json!([one, {"identifier":"second","privileges":["read"]}]);
        assert!(request(Some(&rar)).is_none());
        rar[0]["organizations"] =
            json!([{"identifier":"first","privileges":["read"],"administrative_access":true}]);
        assert!(request(Some(&rar)).is_none());
        rar[0]["organizations"] =
            json!([{"identifier":"first","privileges":["organization.members.manage"]}]);
        assert!(request(Some(&rar)).is_none());
    }
}
