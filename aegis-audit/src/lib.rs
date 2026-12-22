//! A log in which any change, removal or reordering of entries can be detected.
//!
//! The files follow format version 2 of Tamper-Evident-Logging-System, whose
//! `docs/FORMAT.md` is the specification. Its test vectors are in `tests/vectors`.

pub mod json;
mod keys;
mod log;
mod merkle;
mod record;

pub use keys::{Keys, MAC_KEY_FILE, PUBLIC_KEY_FILE, SIGNING_KEY_FILE, load_public_key};
pub use log::{Error, Log, Verification, verify};
pub use record::{Entry, FORMAT_VERSION, Hash, Head};
