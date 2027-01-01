//! Extract source-bound SQL components at build time; malformed or missing
//! components prevent compilation rather than panicking during server startup.
use std::{collections::BTreeSet, env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    let mut names = BTreeSet::new();
    let migrations = [
        "../../db/migrations/20261105000000_organizations.sql",
        "../../db/migrations/20261112000000_notification_outbox.sql",
        "../../db/migrations/20261120000000_organization_display.sql",
        "../../db/migrations/20261126110000_registration_after_withdrawal.sql",
        "../../db/migrations/20261130100000_hosted_catalog_convergence.sql",
        "../../db/migrations/20261204010000_verified_contact_recovery.sql",
        "../../db/migrations/20261204020000_minimal_logout_confirmations.sql",
        "../../db/migrations/20261208010000_remembered_consents.sql",
        "../../db/migrations/20261208020000_offline_consent_policies.sql",
        "../../db/migrations/20261208030000_hosted_palette_acknowledgment.sql",
        "../../db/migrations/20261208040000_hosted_brand_assets.sql",
        "../../db/migrations/20261208050000_notification_wire_formats.sql",
        "../../db/migrations/20261217000000_webauthn_challenges.sql",
        "../../db/migrations/20261225000000_local_factor_storage.sql",
        "../../db/migrations/20261229000000_local_authority_two_axis.sql",
        "../../db/migrations/20261230000000_local_auth_management.sql",
    ];
    for migration in migrations {
        println!("cargo:rerun-if-changed={migration}");
        let source = fs::read_to_string(migration)?;
        for component in source.split("-- BEGIN ORGANIZATIONS COMPONENT ").skip(1) {
            let (name, body) = component.split_once('\n').ok_or("missing component name")?;
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                || !names.insert(name.to_owned())
            {
                return Err("invalid or duplicate SQL component".into());
            }
            let end = format!("-- END ORGANIZATIONS COMPONENT {name}\n");
            let (sql, _) = body.split_once(&end).ok_or("incomplete SQL component")?;
            if sql.contains("-- END ORGANIZATIONS COMPONENT ") {
                return Err("mismatched SQL component terminator".into());
            }
            fs::write(output.join(format!("{name}.sql")), sql)?;
        }
    }
    if names.is_empty() {
        return Err("missing Organizations SQL components".into());
    }
    Ok(())
}
