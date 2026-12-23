use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "/etc/aegis/aegis.toml";

/// More than any disk needs. Very large numbers would be beyond the end of the clock.
const MAX_TIMEOUT_SECS: u64 = 7 * 24 * 3600;

/// `/etc/aegis/aegis.toml`. Every setting has a default, and unknown ones are an error,
/// because a misspelt setting would otherwise be ignored in silence.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub scan: Scan,
    pub policy: Policy,
    pub audit: Audit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scan {
    /// How much of each disk to read, in MiB. 0 reads all of it.
    pub limit_mib: u64,
    /// How long the scan of one disk may take. What was read until then is reported.
    pub timeout_secs: u64,
    /// Directories with YARA rules (`*.yar`).
    pub rules: Vec<PathBuf>,
}

impl Default for Scan {
    fn default() -> Self {
        Scan {
            limit_mib: 4096,
            timeout_secs: 900,
            rules: vec!["/usr/share/aegis/rules".into(), "/etc/aegis/rules.d".into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Let hubs work without approval. The devices behind them still need it.
    pub allow_hubs: bool,
    /// During the boot, wait until no device has appeared for this long, and trust those
    /// that did. Without this, a keyboard that Linux finds late would be locked out.
    pub boot_settle_secs: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { allow_hubs: true, boot_settle_secs: 5 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Audit {
    /// Start a new audit log when the current one has reached this size, in MiB.
    pub max_size_mib: u64,
}

impl Default for Audit {
    fn default() -> Self {
        Audit { max_size_mib: 64 }
    }
}

impl Config {
    /// A missing file means the defaults. An unreadable or wrong one is an error.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
        .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if !(1..=MAX_TIMEOUT_SECS).contains(&config.scan.timeout_secs) {
            return Err("scan.timeout_secs must be from 1 to 604800, which is a week".into());
        }
        if config.scan.limit_mib > u64::MAX >> 20 {
            return Err("scan.limit_mib is too large".into());
        }
        if config.policy.boot_settle_secs > 60 {
            return Err("policy.boot_settle_secs must not be more than 60".into());
        }
        if config.audit.max_size_mib == 0 || config.audit.max_size_mib > u64::MAX >> 20 {
            return Err("audit.max_size_mib is out of range".into());
        }
        if config.scan.rules.iter().any(|dir| !dir.is_absolute()) {
            return Err("scan.rules must be absolute paths".into());
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_file_shows_the_defaults() {
        let shipped = include_str!("../../packaging/aegis.toml");
        assert_eq!(Config::parse(shipped).unwrap(), Config::default());
        // The same with every example setting taken out of its comment.
        let active: String =
            shipped.lines().map(|l| l.strip_prefix("#: ").unwrap_or(l).to_owned() + "\n").collect();
        assert_ne!(active, shipped);
        assert_eq!(Config::parse(&active).unwrap(), Config::default());
    }

    #[test]
    fn mistakes_are_errors() {
        for text in [
            "[scan]\nlimit = 5",
            "[sacn]\n",
            "[scan]\ntimeout_secs = 0",
            "[scan]\ntimeout_secs = 9223372036854775807",
            "[scan]\nlimit_mib = -1",
            "[scan]\nlimit_mib = 9223372036854775807",
            "[scan]\nrules = [\"rules\"]",
            "[audit]\nmax_size_mib = 0",
            "[audit]\nmax_size_mib = 9223372036854775807",
            "[policy]\nallow_hubs = \"yes\"",
            "[policy]\nboot_settle_secs = 61",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn only_a_missing_file_means_the_defaults() {
        assert_eq!(Config::load(Path::new("/does/not/exist")).unwrap(), Config::default());
        // Something that is there but cannot be read must not switch settings off silently.
        assert!(Config::load(Path::new("/")).unwrap_err().starts_with("/: "));
    }
}
