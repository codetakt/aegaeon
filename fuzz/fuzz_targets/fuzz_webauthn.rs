#![no_main]
use aegaeon_pure::local_auth::{
    attestation,
    auth_data::{self, Ceremony},
    challenge::{Binding, Purpose},
    client_data, cose,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    let binding = Binding {
        rp_id: "example.org",
        origin: "https://example.org",
        purpose: Purpose::DiscoverableSignIn,
    };
    let _ = client_data::parse(raw).and_then(|doc| doc.verify(binding, &[0; 32]));
    let _ = client_data::decode_challenge(raw);
    if let Some(key) = cose::parse(raw) {
        let _ = key.verification_key();
    }
    let _ = auth_data::parse(raw, &[0; 32], false, Ceremony::Create);
    let _ = auth_data::parse(
        raw,
        &[0; 32],
        false,
        Ceremony::Get {
            eligible: false,
            stored: 0,
        },
    );
    let _ = attestation::parse(raw, &[0; 32], false);
});
