//! Reads a disk and looks for known patterns.
//!
//! It looks at the raw disk and not at files. Mounting an unknown file system would hand
//! hostile data to the kernel. The price: a pattern is missed if it is compressed,
//! encrypted, or split because the file is fragmented.

mod rules;
mod scan;
pub mod worker;

pub use rules::load as load_rules;
pub use scan::{Sample, Scan, changed_samples, scan};
