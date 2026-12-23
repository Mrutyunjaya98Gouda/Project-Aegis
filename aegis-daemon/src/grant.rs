//! What a connected device may do, as files in `/run/aegis/grants`.
//!
//! The udev helper reads them to decide about each disk, and the daemon reads them after a
//! restart. They are gone after a reboot. Whatever has no valid grant is kept off.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aegis_common::device::Access;
use serde::{Deserialize, Serialize};

use crate::disk::{Disk, DiskIdentity};
use crate::usb::Key;

pub const RUN: &str = "/run/aegis";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Connected before Aegis started.
    Trusted,
    Approved(Access),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub key: Key,
    pub permission: Permission,
    /// The disks that were checked, with their sequence numbers. Any other disk of the
    /// device, for example a card that was put into a reader later, stays protected.
    pub disks: Vec<(DiskIdentity, u64)>,
}

/// What the udev rules do with a disk or a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskState {
    /// Read-only, and hidden from desktop programs.
    Held,
    ReadOnly,
    Free,
}

impl Grant {
    /// The same for the node of the device itself, through which any command can be sent.
    pub fn for_device(&self) -> DiskState {
        match self.permission {
            Permission::Approved(Access::ReadOnly) => DiskState::ReadOnly,
            _ => DiskState::Free,
        }
    }

    pub fn for_disk(&self, disk: &Disk) -> DiskState {
        let was_checked = self
            .disks
            .iter()
            .any(|(id, sequence)| *id == disk.identity && *sequence == disk.sequence);
        match self.permission {
            // These were never limited to certain disks.
            Permission::Trusted | Permission::Approved(Access::Full) => DiskState::Free,
            Permission::Approved(Access::ReadWrite) if was_checked => DiskState::Free,
            Permission::Approved(Access::ReadOnly) if was_checked => DiskState::ReadOnly,
            Permission::Approved(_) => DiskState::Held,
        }
    }
}

/// The directory with the grants, and the marker that says that Aegis is in charge.
#[derive(Debug, Clone)]
pub struct Grants {
    run: PathBuf,
}

impl Default for Grants {
    fn default() -> Self {
        Grants { run: RUN.into() }
    }
}

impl Grants {
    pub fn in_directory(run: &Path) -> Self {
        Grants { run: run.to_owned() }
    }

    fn marker(&self) -> PathBuf {
        self.run.join("enforcing")
    }

    fn directory(&self) -> PathBuf {
        self.run.join("grants")
    }

    fn file(&self, key: &Key) -> PathBuf {
        self.directory().join(format!("{}@{}", key.port, key.devnum))
    }

    /// Whether Aegis has been started since the machine was, and was not undone.
    pub fn is_enforcing(&self) -> bool {
        self.marker().exists()
    }

    pub fn set_enforcing(&self) -> io::Result<()> {
        OpenOptions::new().write(true).create(true).truncate(true).open(self.marker()).map(drop)
    }

    /// The marker goes first. Without it, the udev rules do nothing.
    pub fn clear(&self) -> io::Result<()> {
        for result in [fs::remove_file(self.marker()), fs::remove_dir_all(self.directory())] {
            match result {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn save(&self, grant: &Grant) -> io::Result<()> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(self.directory())?;
        let path = self.file(&grant.key);
        let temporary = path.with_extension("tmp");
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?
            .write_all(&serde_json::to_vec(grant)?)?;
        fs::rename(temporary, path)
    }

    pub fn load(&self, key: &Key) -> Option<Grant> {
        let grant: Grant = serde_json::from_slice(&fs::read(self.file(key)).ok()?).ok()?;
        (grant.key == *key).then_some(grant)
    }

    pub fn remove(&self, key: &Key) -> io::Result<()> {
        match fs::remove_file(self.file(key)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(inode: u64) -> Key {
        Key { port: "1-2.3".into(), devnum: 7, inode }
    }

    #[test]
    fn a_grant_is_only_valid_for_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Grants::in_directory(dir.path());
        let grant = Grant { key: key(1), permission: Permission::Trusted, disks: vec![] };
        grants.save(&grant).unwrap();
        assert_eq!(grants.load(&key(1)), Some(grant.clone()));
        // Another device in the same port, with the same number after a wrap-around.
        assert_eq!(grants.load(&key(2)), None);
        fs::write(grants.file(&key(1)), "{").unwrap();
        assert_eq!(grants.load(&key(1)), None);
        grants.remove(&key(1)).unwrap();
        grants.remove(&key(1)).unwrap();
    }

    #[test]
    fn only_a_checked_disk_is_opened() {
        let root = tempfile::tempdir().unwrap();
        let read = |sequence: u64, sectors: u64| {
            let path = root.path().join("1-2/1-2:1.0/host1/target1:0:0/1:0:0:0/block/sda");
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("size"), sectors.to_string()).unwrap();
            fs::write(path.join("diskseq"), sequence.to_string()).unwrap();
            Disk::read(&path, &root.path().join("1-2")).unwrap()
        };
        let checked = read(5, 100);
        let others = [read(6, 100), read(5, 200)];
        for (permission, for_device, for_checked, for_others) in [
            (Permission::Trusted, DiskState::Free, DiskState::Free, DiskState::Free),
            (Permission::Approved(Access::Full), DiskState::Free, DiskState::Free, DiskState::Free),
            (
                Permission::Approved(Access::ReadWrite),
                DiskState::Free,
                DiskState::Free,
                DiskState::Held,
            ),
            (
                Permission::Approved(Access::ReadOnly),
                DiskState::ReadOnly,
                DiskState::ReadOnly,
                DiskState::Held,
            ),
        ] {
            let disks = vec![(checked.identity.clone(), checked.sequence)];
            let grant = Grant { key: key(1), permission, disks };
            assert_eq!(grant.for_device(), for_device, "{permission:?}");
            assert_eq!(grant.for_disk(&checked), for_checked, "{permission:?}");
            // Another card in a reader, and a disk that has another size now.
            for other in &others {
                assert_eq!(grant.for_disk(other), for_others, "{permission:?}");
            }
        }
    }

    #[test]
    fn a_grant_that_cannot_be_deleted_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Grants::in_directory(dir.path());
        fs::create_dir_all(grants.file(&key(1)).join("x")).unwrap();
        assert!(grants.remove(&key(1)).is_err());
        fs::create_dir(grants.marker()).unwrap();
        assert!(grants.clear().is_err());
    }

    #[test]
    fn clearing_works_in_every_state() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Grants::in_directory(dir.path());
        grants.clear().unwrap();
        grants.set_enforcing().unwrap();
        grants
            .save(&Grant { key: key(1), permission: Permission::Trusted, disks: vec![] })
            .unwrap();
        assert!(grants.is_enforcing());
        grants.clear().unwrap();
        assert!(!grants.is_enforcing());
        assert_eq!(grants.load(&key(1)), None);
    }
}
