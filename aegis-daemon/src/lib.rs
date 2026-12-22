//! Keeps new USB devices off until they are checked and approved.
//!
//! [`guard`] decides, and knows nothing about Linux. [`linux`] acts: it is the only part
//! that touches devices. `docs/KERNEL.md` lists what it relies on, with the tests for it.

pub mod audit;
pub mod disk;
pub mod grant;
pub mod guard;
pub mod linux;
pub mod notify;
pub mod recover;
pub mod remembered;
pub mod server;
pub mod uevent;
pub mod usb;
