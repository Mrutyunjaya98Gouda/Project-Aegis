//! What a USB device sends. It decides how the device is treated.
#![no_main]

use aegis_common::descriptors::{Kind, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    let Ok(descriptors) = parse(raw) else { return };
    let can = |class| descriptors.interfaces.iter().any(|i| i.class == class);
    let only = |class| descriptors.interfaces.iter().all(|i| i.class == class);
    match descriptors.kind() {
        // These two are switched on without a person: a hub for good, a disk for the scan.
        Kind::Hub => assert!(can(9) && only(9)),
        Kind::Storage => assert!(can(8) && only(8)),
        Kind::Other => assert!(!can(8)),
        // Also a disk that calls itself something else as a whole.
        Kind::Disguised | Kind::Malformed => {}
    }
});
