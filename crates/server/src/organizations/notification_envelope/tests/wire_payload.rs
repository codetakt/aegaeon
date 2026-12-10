use super::*;
use serde_json::{json, Value};

#[test]
fn branded_payload_must_match_the_authenticated_route_before_sealing_or_returning_bytes() {
    let (private, public, pin) = material();
    let (producer, worker) = pair(version("key_1"), &private, &public, pin);
    let rsa = OaepPublicEncryptingKey::new(
        aws_lc_rs::rsa::PublicEncryptingKey::from_der(&public).unwrap(),
    )
    .unwrap();
    for organization in [false, true] {
        let mut ctx = context();
        if organization {
            ctx.purpose = "organization_invitation".into();
        } else {
            ctx.scope = Scope::Environment {
                environment_id: id(4),
            };
            ctx.organization_generation = Revision::NotApplicable;
            ctx.purpose = "contact_changed".into();
        }
        ctx.template.clone_from(&ctx.purpose);
        ctx.adapter_wire_version = Some(4);
        let mut body = json!({
            "version": 4, "templateVersion": 1, "template": ctx.template,
            "scope": if organization { "organization" } else { "environment" },
            "messageId": ctx.message_id, "environmentId": id(4), "expiresAt": ctx.expires_at,
            "presentation": {"locale":"ja"}
        });
        if organization {
            body["domainId"] = json!(id(5));
        }
        let good = serde_json::to_vec(&body).unwrap();
        ctx.payload_digest = sha256_digest(&good);
        let wire = producer.seal(&ctx, &good, NOW).unwrap();
        assert_eq!(
            worker.open("key_1", &ctx, &wire, NOW).unwrap().as_slice(),
            good
        );

        for (field, other) in [
            ("version", json!(3)),
            ("templateVersion", json!(2)),
            ("template", json!("contact_verification")),
            (
                "scope",
                json!(if organization {
                    "environment"
                } else {
                    "organization"
                }),
            ),
            ("messageId", json!(id(55))),
            ("environmentId", json!(id(56))),
            ("expiresAt", json!(ctx.expires_at + 1)),
            ("domainId", json!(id(57))),
            ("domainId", Value::Null),
        ] {
            let mut different = body.clone();
            different[field] = other;
            let bytes = serde_json::to_vec(&different).unwrap();
            ctx.payload_digest = sha256_digest(&bytes);
            assert_eq!(
                producer.seal(&ctx, &bytes, NOW),
                Err(Error::InvalidInput),
                "{field}"
            );
            let header = protected(&ctx, "key_1", &pin).unwrap();
            let wire = seal_with_provider(&rsa, &header, &bytes);
            assert!(
                matches!(
                    worker.open("key_1", &ctx, &wire, NOW),
                    Err(Error::OpenFailed)
                ),
                "{field}"
            );
        }
    }
}
