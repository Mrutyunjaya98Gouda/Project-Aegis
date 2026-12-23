//! The messages on the socket: one JSON object per line, and one answer per request.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::device::{Access, Device};

pub const SOCKET: &str = "/run/aegis/aegis.sock";
pub const GROUP: &str = "aegis";
/// The longest request that the daemon reads.
pub const MAX_REQUEST_BYTES: u64 = 4096;
const MAX_RESPONSE_BYTES: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Devices,
    Approve {
        id: String,
        access: Access,
        /// Needed for a device in quarantine.
        #[serde(default)]
        accept_risk: bool,
        /// Approve it by itself next time. Only root may ask for this.
        #[serde(default)]
        remember: bool,
    },
    Block {
        id: String,
    },
    Eject {
        id: String,
    },
    Rescan {
        id: String,
    },
    Remembered,
    /// Only root may ask for this.
    Forget {
        key: String,
    },
    /// The newest entries of the audit log, newest first.
    AuditLog {
        limit: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    Status(DaemonStatus),
    Devices { devices: Vec<Device> },
    Device { device: Device },
    Remembered { devices: Vec<Remembered> },
    AuditLog { entries: Vec<AuditEntry> },
    Done,
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub uptime_secs: u64,
    /// New devices are refused by every USB controller.
    pub enforcing: bool,
    /// YARA rules in use.
    pub rules: usize,
    pub audit_entries: u64,
    /// Things that need attention. Empty if all is well.
    pub warnings: Vec<String>,
}

/// A device that is approved without asking when it is plugged in again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remembered {
    pub key: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub product: String,
    pub serial: String,
    pub port: String,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    /// Seconds since 1970.
    pub time: u64,
    pub event: String,
    pub actor: String,
    pub description: String,
    pub metadata: serde_json::Value,
}

/// Sends one request and waits for the answer.
pub fn call(socket: &Path, request: &Request, timeout: Duration) -> std::io::Result<Response> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all((serde_json::to_string(request)? + "\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(stream.take(MAX_RESPONSE_BYTES)).read_line(&mut line)?;
    if line.is_empty() {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(serde_json::from_str(&line)?)
}

/// Asks the running daemon. An error is a sentence for the person who asked.
pub fn ask(request: &Request) -> Result<Response, String> {
    let timeout = Duration::from_secs(match request {
        // The device is switched on, and samples of a disk are read again.
        Request::Approve { .. } => 180,
        // What was written to the disk may still be in memory, and the disk may be slow.
        Request::Block { .. } | Request::Eject { .. } | Request::Rescan { .. } => 3600,
        _ => 30,
    });
    match call(Path::new(SOCKET), request, timeout) {
        Ok(Response::Error { message }) => Err(message),
        Ok(response) => Ok(response),
        Err(e) => Err(match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "you are not in the group aegis. An administrator can add you: \
                 sudo usermod -aG aegis NAME. Then log in again"
                    .into()
            }
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                "Aegis is not running. See: systemctl status aegis".into()
            }
            _ => format!("no answer from Aegis: {e}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_options_are_off_unless_named() {
        let request = r#"{"request":"approve","id":"a","access":"read_only"}"#;
        assert_eq!(
            serde_json::from_str::<Request>(request).unwrap(),
            Request::Approve {
                id: "a".into(),
                access: Access::ReadOnly,
                accept_risk: false,
                remember: false
            }
        );
    }

    #[test]
    fn unknown_requests_and_fields_are_errors() {
        for text in [
            r#"{"request":"shutdown"}"#,
            r#"{"request":"approve","id":"a"}"#,
            r#"{"request":"approve","id":"a","access":"root"}"#,
            r#"{"request":"block","id":"a","acces":"full"}"#,
            "[]",
        ] {
            assert!(serde_json::from_str::<Request>(text).is_err(), "{text}");
        }
    }
}
