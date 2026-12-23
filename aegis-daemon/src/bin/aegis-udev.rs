//! Called by the udev rules for every USB device, and for every disk that belongs to one.
//!
//! Protects a disk against writing before any other program hears of it, and prints what
//! the rules should do. Without a valid grant, that is to hide it.

use std::path::Path;
use std::process::ExitCode;

use aegis_daemon::disk::Disk;
use aegis_daemon::grant::{DiskState, Grants};
use aegis_daemon::usb::UsbDevice;

/// The disk (not one of its partitions) and the USB device that a path in sysfs is in. There
/// is no disk if the path is the USB device itself.
fn find(path: &Path) -> std::io::Result<(Option<Disk>, UsbDevice)> {
    let missing = std::io::ErrorKind::NotFound;
    // Interfaces have no `devnum`.
    if path.join("devnum").exists() {
        return Ok((None, UsbDevice::open_path(path)?));
    }
    let disk = path.ancestors().find(|p| p.join("diskseq").exists()).ok_or(missing)?;
    let device = disk.ancestors().find(|p| p.join("devnum").exists()).ok_or(missing)?;
    Ok((Some(Disk::read(disk, device)?), UsbDevice::open_path(device)?))
}

fn main() -> ExitCode {
    let Some(devpath) = std::env::args().nth(1) else {
        eprintln!("usage: aegis-udev DEVPATH");
        return ExitCode::FAILURE;
    };
    let path = Path::new("/sys").join(devpath.trim_start_matches('/'));
    let (state, result) = match std::fs::canonicalize(&path).and_then(|path| find(&path)) {
        Ok((disk, device)) => {
            let grant = Grants::default().load(&device.key);
            let state = match (&grant, &disk) {
                (None, _) => DiskState::Held,
                (Some(grant), Some(disk)) => grant.for_disk(disk),
                (Some(grant), None) => grant.for_device(),
            };
            let result = match (state, disk) {
                (DiskState::Held | DiskState::ReadOnly, Some(disk)) => disk.set_read_only(true),
                _ => Ok(()),
            };
            (state, result)
        }
        Err(e) => (DiskState::Held, Err(e)),
    };
    println!(
        "AEGIS_STATE={}",
        match state {
            DiskState::Held => "held",
            DiskState::ReadOnly => "read-only",
            DiskState::Free => "free",
        }
    );
    if let Err(e) = result {
        // The daemon protects the disk as well, and refuses it if that fails.
        eprintln!("aegis-udev: {}: {e}", path.display());
    }
    ExitCode::SUCCESS
}
