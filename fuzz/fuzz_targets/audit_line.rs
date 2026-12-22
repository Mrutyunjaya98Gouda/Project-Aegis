//! A line of an audit log that somebody may have changed. There must be one way only to
//! write an entry, or a change could go unnoticed.
#![no_main]

use aegis_audit::{Entry, Head};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|line: &[u8]| {
    if let Ok(entry) = Entry::from_line(line) {
        assert_eq!(entry.to_line().as_bytes(), line);
    }
    if let Ok(head) = Head::from_line(line) {
        assert_eq!(head.to_line().as_bytes(), line);
    }
});
