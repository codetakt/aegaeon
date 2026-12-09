#![no_main]
#![forbid(unsafe_code)]

use aegaeon_server::hosted_brand_asset::{canonicalize_png, MAX_PNG_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(png) = canonicalize_png(input) {
        assert!(png.len() <= MAX_PNG_BYTES);
        assert_eq!(canonicalize_png(&png).as_deref().ok(), Some(png.as_slice()));
    }
});
