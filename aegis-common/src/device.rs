use serde::{Deserialize, Serialize};

use crate::descriptors::{Interface, Kind};

/// A connected device, from the moment it is plugged in until it is removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// Random, and new for each connection. A decision about one device can therefore
    /// never reach another one that was plugged into the same port.
    pub id: String,
    /// The kernel's name for the port, for example `1-2.3`.
    pub port: String,
    pub devnum: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub manufacturer: String,
    pub product: String,
    pub serial: String,
    pub kind: Kind,
    pub interfaces: Vec<Interface>,
    pub status: Status,
    /// Only while it is approved.
    pub access: Option<Access>,
    /// Why it has this status, if that is not obvious.
    pub reason: String,
    pub scan: Option<ScanReport>,
    /// Seconds since 1970.
    pub connected_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// It was connected before Aegis started, so it was never checked.
    Trusted,
    /// Being scanned, or being approved.
    Busy,
    /// Off, and waits for a decision.
    Waiting,
    /// Off, and there is a reason to keep it off.
    Quarantined,
    Approved,
    Blocked,
    Ejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// A disk that can be read, but not written to.
    ReadOnly,
    /// A disk without restrictions.
    ReadWrite,
    /// A device that is not a disk.
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Everything was read, and no rule matched.
    Clean,
    /// No rule matched in the part that was read.
    Partial,
    Findings,
    /// It could not be scanned. This is never the same as clean.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub outcome: Outcome,
    pub bytes_total: u64,
    pub bytes_read: u64,
    pub findings: Vec<Finding>,
    /// Empty unless something went wrong.
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub description: String,
    /// Where on the disk the first match starts, in bytes.
    pub offset: u64,
}
