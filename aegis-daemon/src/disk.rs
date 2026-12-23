//! The disks of a USB device, and the kernel's write protection for them.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use nix::libc::c_int;
use nix::sys::stat::makedev;
use serde::{Deserialize, Serialize};

nix::ioctl_write_ptr_bad!(blkroset, nix::request_code_none!(0x12, 93), c_int);
nix::ioctl_read_bad!(blkroget, nix::request_code_none!(0x12, 94), c_int);

/// What must stay the same between a scan and an approval, and afterwards.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiskIdentity {
    /// Interface of the device, then channel, target and unit.
    pub unit: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Disk {
    pub identity: DiskIdentity,
    /// The kernel counts this up for every disk, and when a card is changed in a reader.
    pub sequence: u64,
    /// For example `sdb`.
    pub name: String,
    sysfs: PathBuf,
}

fn attribute(directory: &Path, name: &str) -> io::Result<String> {
    Ok(fs::read_to_string(directory.join(name))?.trim().to_owned())
}

fn number(directory: &Path, name: &str) -> io::Result<u64> {
    attribute(directory, name)?.parse().map_err(|_| io::ErrorKind::InvalidData.into())
}

/// The SCSI address of a device, `host:channel:target:unit`, without the host. The kernel
/// gives a disk another host each time it is connected.
fn address_without_host(name: &str) -> Option<&str> {
    let (host, rest) = name.split_once(':')?;
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    (is_number(host) && rest.split(':').count() == 3 && rest.split(':').all(is_number))
        .then_some(rest)
}

impl Disk {
    /// Reads a disk below `device`. Both paths have no symbolic links.
    pub fn read(sysfs: &Path, device: &Path) -> io::Result<Self> {
        let below = sysfs.strip_prefix(device).map_err(|_| io::ErrorKind::NotFound)?;
        let mut parts = below.iter().filter_map(|part| part.to_str());
        let interface = parts.next().and_then(|name| name.split_once(':')).map(|(_, i)| i);
        let address = parts.find_map(address_without_host);
        let (Some(interface), Some(address)) = (interface, address) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        Ok(Disk {
            identity: DiskIdentity {
                unit: format!("{interface}/{address}"),
                bytes: number(sysfs, "size")?.saturating_mul(512),
            },
            sequence: number(sysfs, "diskseq")?,
            name: sysfs.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned(),
            sysfs: sysfs.to_owned(),
        })
    }

    fn open_node(&self, sysfs: &Path, flags: OFlag) -> io::Result<File> {
        let name = sysfs.file_name().unwrap_or_default();
        let file = OpenOptions::new()
            .read(true)
            // Without O_NONBLOCK, opening a drive without a medium fails.
            .custom_flags((flags | OFlag::O_NONBLOCK).bits())
            .open(Path::new("/dev").join(name))?;
        let expected = attribute(sysfs, "dev")?;
        let (major, minor) = expected.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
        let parse = |n: &str| n.parse().map_err(|_| io::Error::from(io::ErrorKind::InvalidData));
        let metadata = file.metadata()?;
        if !metadata.file_type().is_block_device()
            || metadata.rdev() != makedev(parse(major)?, parse(minor)?)
        {
            return Err(io::Error::other(format!("/dev/{} is another device", self.name)));
        }
        Ok(file)
    }

    pub fn open(&self) -> io::Result<File> {
        self.open_node(&self.sysfs, OFlag::empty())
    }

    /// Fails if the disk is mounted or used otherwise. That includes its partitions.
    pub fn check_unused(&self) -> io::Result<()> {
        self.open_node(&self.sysfs, OFlag::O_EXCL).map(drop)
    }

    fn partitions(&self) -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.sysfs)? {
            let path = entry?.path();
            if path.join("partition").exists() {
                found.push(path);
            }
        }
        Ok(found)
    }

    /// Switches the write protection of the disk and its partitions, and asks the kernel
    /// whether it took effect.
    pub fn set_read_only(&self, read_only: bool) -> io::Result<()> {
        // The disk itself first: its protection also covers the partitions.
        for sysfs in std::iter::once(self.sysfs.clone()).chain(self.partitions()?) {
            let node = match self.open_node(&sysfs, OFlag::empty()) {
                // The kernel is reading the partition table again.
                Err(_) if sysfs != self.sysfs && !sysfs.exists() => continue,
                other => other?,
            };
            // SAFETY: both calls take a pointer to one integer that lives long enough.
            let actual = unsafe {
                blkroset(node.as_raw_fd(), &c_int::from(read_only))?;
                let mut actual = -1;
                blkroget(node.as_raw_fd(), &mut actual)?;
                actual
            };
            if actual != c_int::from(read_only) {
                return Err(io::Error::other(format!(
                    "the kernel did not change the write protection of {}",
                    sysfs.display()
                )));
            }
        }
        Ok(())
    }

    /// Has udev apply its rules again, as if the disk was new. For the rest of the system it
    /// is: the rules had hidden it. Many rules of others only look at the action `add`.
    pub fn announce(&self) -> io::Result<()> {
        for sysfs in std::iter::once(self.sysfs.clone()).chain(self.partitions()?) {
            fs::write(sysfs.join("uevent"), "add")?;
        }
        Ok(())
    }

    /// Writes what is still in memory.
    pub fn flush(&self) -> io::Result<()> {
        self.open()?.sync_all()
    }
}

/// The disks below a USB device, given by its path without symbolic links.
pub fn disks(device: &Path) -> io::Result<Vec<Disk>> {
    let mut disks = Vec::new();
    for entry in fs::read_dir("/sys/block")? {
        let Ok(sysfs) = fs::canonicalize(entry?.path()) else { continue };
        if sysfs.starts_with(device) {
            match Disk::read(&sysfs, device) {
                Ok(disk) => disks.push(disk),
                Err(_) if !sysfs.exists() => {}
                Err(e) => return Err(e),
            }
        }
    }
    disks.sort();
    Ok(disks)
}

/// Whether a disk could not be opened because the kernel has not finished adding it: there
/// is no device node yet, or one without a disk behind it.
pub fn is_not_ready(error: &io::Error) -> bool {
    use nix::libc::{ENODEV, ENOENT, ENXIO};
    matches!(error.raw_os_error(), Some(ENOENT | ENXIO | ENODEV))
}

/// SCSI units of a device that should have a disk, but do not have one yet.
pub fn has_unfinished_units(device: &Path) -> io::Result<bool> {
    let entries = match fs::read_dir("/sys/bus/scsi/devices") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        other => other?,
    };
    for entry in entries {
        let Ok(unit) = fs::canonicalize(entry?.path()) else { continue };
        // Types 0, 5, 7 and 14 are the ones that Linux shows as a disk.
        if unit.starts_with(device)
            && matches!(attribute(&unit, "type").as_deref(), Ok("0" | "5" | "7" | "14"))
            && !unit.join("block").exists()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scsi_addresses() {
        assert_eq!(address_without_host("6:0:0:1"), Some("0:0:1"));
        for other in ["2-2:1.0", "target6:0:0", "host6", "6:0:0", "6:0:0:0:0", "::::", ""] {
            assert_eq!(address_without_host(other), None, "{other}");
        }
    }

    #[test]
    fn a_disk_keeps_its_identity_on_another_host() {
        let read = |host: u32, name: &str| {
            let root = tempfile::tempdir().unwrap();
            let device = root.path().join("usb2/2-2");
            let disk = device
                .join(format!("2-2:1.0/host{host}/target{host}:0:0/{host}:0:0:1/block/{name}"));
            fs::create_dir_all(&disk).unwrap();
            fs::write(disk.join("size"), "2048\n").unwrap();
            fs::write(disk.join("diskseq"), format!("{host}\n")).unwrap();
            Disk::read(&disk, &device).unwrap()
        };
        let (first, second) = (read(6, "sda"), read(17, "sdk"));
        assert_eq!(first.identity, second.identity);
        assert_eq!(first.identity.unit, "1.0/0:0:1");
        assert_eq!(first.identity.bytes, 1 << 20);
        assert_ne!(first.sequence, second.sequence);
    }

    /// A disk whose directory in sysfs has a certain name and device number.
    fn pretend(root: &Path, name: &str, number: &str) -> Disk {
        let device = root.join("1-2");
        let path = device.join(format!("1-2:1.0/host1/target1:0:0/1:0:0:0/block/{name}"));
        fs::create_dir_all(&path).unwrap();
        for (attribute, value) in [("size", "8"), ("diskseq", "1"), ("dev", number)] {
            fs::write(path.join(attribute), value).unwrap();
        }
        Disk::read(&path, &device).unwrap()
    }

    #[test]
    fn only_the_right_node_is_opened() {
        let root = tempfile::tempdir().unwrap();
        // Not a disk, although even the number is the same.
        let error = pretend(root.path(), "null", "1:3").open().unwrap_err();
        assert!(error.to_string().contains("another device"), "{error}");
        for number in ["", "1", "a:b", "1:"] {
            assert!(pretend(root.path(), "null", number).open().is_err(), "{number:?}");
        }
        let missing = pretend(root.path(), "no-such-disk", "8:0");
        assert!(is_not_ready(&missing.open().unwrap_err()));
        assert!(is_not_ready(&missing.set_read_only(true).unwrap_err()));
        assert!(!is_not_ready(&io::ErrorKind::InvalidData.into()));
        assert!(missing.check_unused().is_err() && missing.flush().is_err());
    }

    #[test]
    fn partitions_are_announced_with_their_disk() {
        let root = tempfile::tempdir().unwrap();
        let disk = pretend(root.path(), "null", "1:3");
        for name in ["null1", "queue"] {
            fs::create_dir(disk.sysfs.join(name)).unwrap();
        }
        fs::write(disk.sysfs.join("null1/partition"), "1").unwrap();
        assert_eq!(disk.partitions().unwrap(), [disk.sysfs.join("null1")]);
        disk.announce().unwrap();
        for path in [disk.sysfs.clone(), disk.sysfs.join("null1")] {
            assert_eq!(fs::read_to_string(path.join("uevent")).unwrap(), "add");
        }
    }

    #[test]
    fn what_is_not_a_disk_of_the_device_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let disk = pretend(root.path(), "sda", "8:0");
        let device = root.path().join("1-2");
        assert!(Disk::read(&disk.sysfs, &root.path().join("1-3")).is_err());
        assert!(Disk::read(&device.join("1-2:1.0/host1"), &device).is_err());
        assert!(Disk::read(&device, &device).is_err());
        fs::write(disk.sysfs.join("size"), "-1").unwrap();
        assert!(Disk::read(&disk.sysfs, &device).is_err());
    }
}
