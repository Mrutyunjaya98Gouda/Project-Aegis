//! USB devices in sysfs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use serde::{Deserialize, Serialize};

const DEVICES: &str = "/sys/bus/usb/devices";
/// The default for controllers that are added later, such as those in a dock.
const DEFAULT_FOR_NEW_CONTROLLERS: &str = "/sys/module/usbcore/parameters/authorized_default";

/// Identifies one connection of one device. Linux uses the port name again for the next
/// device, and after a while also the device number, but never the inode in sysfs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Key {
    pub port: String,
    pub devnum: u32,
    pub inode: u64,
}

/// An open directory in sysfs. If the device is removed, every access fails, even if
/// another device has taken its place and its name.
#[derive(Debug)]
pub struct UsbDevice {
    pub key: Key,
    /// Without symbolic links, for example `/sys/devices/pci0000:00/.../usb1/1-2`.
    pub path: PathBuf,
    directory: File,
}

fn read_text(mut file: File) -> io::Result<String> {
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text.trim_end_matches('\n').to_owned())
}

impl UsbDevice {
    pub fn open(port: &str) -> io::Result<Self> {
        Self::open_path(&fs::canonicalize(Path::new(DEVICES).join(port))?)
    }

    pub fn open_path(path: &Path) -> io::Result<Self> {
        let directory =
            OpenOptions::new().read(true).custom_flags(OFlag::O_DIRECTORY.bits()).open(path)?;
        let port = path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        let mut device = UsbDevice {
            key: Key { port, devnum: 0, inode: directory.metadata()?.ino() },
            path: path.to_owned(),
            directory,
        };
        device.key.devnum = device.number("devnum")?;
        Ok(device)
    }

    /// Opens a device again, unless something else is connected by now.
    pub fn reopen(key: &Key) -> io::Result<Self> {
        let device = Self::open(&key.port)?;
        if device.key == *key { Ok(device) } else { Err(io::ErrorKind::NotFound.into()) }
    }

    fn open_attribute(&self, name: &str, flags: OFlag) -> io::Result<File> {
        Ok(openat(&self.directory, name, flags | OFlag::O_CLOEXEC, Mode::empty())?.into())
    }

    pub fn read(&self, name: &str) -> io::Result<String> {
        read_text(self.open_attribute(name, OFlag::O_RDONLY)?)
    }

    pub fn write(&self, name: &str, value: &str) -> io::Result<()> {
        self.open_attribute(name, OFlag::O_WRONLY)?.write_all(value.as_bytes())
    }

    pub fn number(&self, name: &str) -> io::Result<u32> {
        self.read(name)?.trim().parse().map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub fn descriptors(&self) -> io::Result<Vec<u8>> {
        let mut raw = Vec::new();
        self.open_attribute("descriptors", OFlag::O_RDONLY)?.read_to_end(&mut raw)?;
        Ok(raw)
    }

    pub fn is_authorized(&self) -> io::Result<bool> {
        Ok(self.read("authorized")? != "0")
    }

    /// Waits until Linux has dealt with a new device. Call this before switching it on.
    ///
    /// Linux announces a device before its own driver for whole devices has looked at it.
    /// If the device is switched on in between, that driver configures it once more: all
    /// interfaces are replaced, and other drivers may take the new ones.
    pub fn wait_until_known(&self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            // The link comes shortly before the driver is done. That is enough, because
            // Linux holds a lock from then on, which a write to `authorized` waits for.
            match self.open_attribute("driver", OFlag::O_PATH | OFlag::O_NOFOLLOW) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => return other.map(drop),
            }
            self.read("devnum")?; // fails if the device was removed
            if Instant::now() > deadline {
                return Err(io::Error::other("Linux did not finish the setup of the device"));
            }
            sleep(Duration::from_millis(5));
        }
    }

    /// Names of the interfaces of the active configuration, such as `1-2:1.0`.
    pub fn interfaces(&self) -> io::Result<Vec<String>> {
        let prefix = format!("{}:", self.key.port);
        let mut names = Vec::new();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Asks the device for its descriptors. The file in sysfs only holds what the device
    /// said when it was plugged in. This also works while the device is not authorized.
    pub fn fresh_descriptors(&self) -> io::Result<Vec<u8>> {
        let node = format!("/dev/bus/usb/{:03}/{:03}", self.number("busnum")?, self.key.devnum);
        let node = OpenOptions::new().read(true).write(true).open(node)?;
        // The name of the node is used again like the port, so check once more.
        if !self.path.exists() || UsbDevice::open_path(&self.path)?.key != self.key {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut all = get_descriptor(&node, 1, 0, 18)?;
        for index in 0..all.get(17).copied().unwrap_or(0) {
            let header = get_descriptor(&node, 2, index, 9)?;
            let [_, _, low, high, ..] = header[..] else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            all.extend(get_descriptor(&node, 2, index, u16::from_le_bytes([low, high]))?);
        }
        Ok(all)
    }
}

#[repr(C)]
pub struct ControlTransfer {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
    timeout_ms: u32,
    data: *mut u8,
}

nix::ioctl_readwrite!(usbdevfs_control, b'U', 0, ControlTransfer);

fn get_descriptor(node: &File, kind: u8, index: u8, length: u16) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; usize::from(length)];
    let mut transfer = ControlTransfer {
        request_type: 0x80, // from the device
        request: 6,         // GET_DESCRIPTOR
        value: u16::from_be_bytes([kind, index]),
        index: 0,
        length,
        timeout_ms: 2000,
        data: data.as_mut_ptr(),
    };
    // SAFETY: the kernel writes at most `length` bytes to `data`, which has that size, and
    // both live until the call returns.
    let received = unsafe { usbdevfs_control(node.as_raw_fd(), &mut transfer) }?;
    data.truncate(usize::try_from(received).unwrap_or(0));
    Ok(data)
}

fn names() -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    match fs::read_dir(DEVICES) {
        Ok(entries) => {
            for entry in entries {
                names.push(entry?.file_name().to_string_lossy().into_owned());
            }
        }
        // There is no USB support in this kernel, or it is not loaded yet.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(names)
}

/// Every connected device, without the controllers themselves.
pub fn devices() -> io::Result<Vec<UsbDevice>> {
    Ok(names()?
        .iter()
        .filter(|name| !name.starts_with("usb") && !name.contains(':'))
        // One that disappears in the meantime is simply not there.
        .filter_map(|name| UsbDevice::open(name).ok())
        .collect())
}

fn write_existing(path: &Path, value: &str) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.write_all(value.as_bytes())
}

/// Sets what happens to devices that are plugged in from now on, for every controller
/// that exists and for those that will be added. Returns whether anything was different.
fn set_default(for_new_controllers: &str, authorized: &str) -> io::Result<bool> {
    let mut changed = false;
    let mut set = |path: &Path, value: &str| -> io::Result<()> {
        if fs::read_to_string(path)?.trim() != value {
            write_existing(path, value)?;
            if fs::read_to_string(path)?.trim() != value {
                return Err(io::Error::other(format!("{} did not change", path.display())));
            }
            changed = true;
        }
        Ok(())
    };
    // This one first. Then no controller can slip through between the two steps.
    match set(Path::new(DEFAULT_FOR_NEW_CONTROLLERS), for_new_controllers) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => other?,
    }
    for name in names()?.iter().filter(|name| name.starts_with("usb")) {
        match set(&Path::new(DEVICES).join(name).join("authorized_default"), authorized) {
            // The controller was removed in the meantime.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
    }
    Ok(changed)
}

pub fn deny_new_devices() -> io::Result<bool> {
    set_default("0", "0")
}

/// The settings that Linux starts with.
pub fn allow_new_devices() -> io::Result<()> {
    set_default("-1", "1")?;
    for name in names()?.iter().filter(|name| name.starts_with("usb")) {
        write_existing(&Path::new(DEVICES).join(name).join("interface_authorized_default"), "1")?;
    }
    Ok(())
}

impl UsbDevice {
    /// Has udev apply its rules again, which decide who may open its node. A device that was
    /// switched on is announced as if it was new, because it is for all other programs.
    pub fn announce(&self, is_on: bool) -> io::Result<()> {
        self.write("uevent", if is_on { "add" } else { "change" })
    }
}

/// Decides whether the interfaces of devices on this device's controller may be used as
/// soon as they appear.
pub fn set_interface_default(device: &UsbDevice, allow: bool) -> io::Result<()> {
    let bus = Path::new(DEVICES).join(format!("usb{}", device.number("busnum")?));
    write_existing(&bus.join("interface_authorized_default"), if allow { "1" } else { "0" })
}

pub fn driver_exists(driver: &str) -> bool {
    Path::new("/sys/bus/usb/drivers").join(driver).exists()
}

pub fn bind(driver: &str, interface: &str) -> io::Result<()> {
    write_existing(&Path::new("/sys/bus/usb/drivers").join(driver).join("bind"), interface)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(directory: &Path) -> UsbDevice {
        fs::write(directory.join("devnum"), "7\n").unwrap();
        UsbDevice::open_path(directory).unwrap()
    }

    #[test]
    fn a_device_is_not_known_before_it_has_its_driver() {
        let directory = tempfile::tempdir().unwrap();
        let device = device(directory.path());
        assert!(device.wait_until_known(Duration::from_millis(30)).is_err());
        let link = directory.path().join("driver");
        let thread = std::thread::spawn(move || {
            sleep(Duration::from_millis(50));
            std::os::unix::fs::symlink("/somewhere", link).unwrap();
        });
        device.wait_until_known(Duration::from_secs(20)).unwrap();
        thread.join().unwrap();
    }

    #[test]
    fn a_removed_device_is_not_waited_for() {
        let directory = tempfile::tempdir().unwrap();
        let device = device(directory.path());
        fs::remove_file(directory.path().join("devnum")).unwrap();
        let error = device.wait_until_known(Duration::from_secs(60)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn another_device_in_the_same_place_is_never_used() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("1-2");
        fs::create_dir(&path).unwrap();
        let old = device(&path);
        fs::write(path.join("authorized"), "0\n").unwrap();
        assert!(!old.is_authorized().unwrap());
        fs::rename(&path, root.path().join("gone")).unwrap();
        fs::create_dir(&path).unwrap();
        let new = device(&path);
        fs::write(path.join("authorized"), "0").unwrap();
        assert_ne!(old.key, new.key);
        // What is written through the old one does not reach the new one.
        old.write("authorized", "1").unwrap();
        assert!(old.is_authorized().unwrap() && !new.is_authorized().unwrap());
        assert!(UsbDevice::reopen(&old.key).is_err());
    }

    #[test]
    fn only_interfaces_of_the_device_itself_are_listed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("1-2");
        for name in ["1-2:1.1", "1-2:1.0", "1-2.1", "power"] {
            fs::create_dir_all(path.join(name)).unwrap();
        }
        let device = device(&path);
        assert_eq!(device.interfaces().unwrap(), ["1-2:1.0", "1-2:1.1"]);
        fs::write(path.join("busnum"), "many").unwrap();
        assert_eq!(device.number("busnum").unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(device.fresh_descriptors().is_err());
    }
}
