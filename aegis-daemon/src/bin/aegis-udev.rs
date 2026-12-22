//! Called by the udev rules for every disk that belongs to a USB device.
//!
//! Protects the disk against writing before any other program hears of it, and prints what
//! the rules should do. Without a valid grant, that is to hide the disk.

use std::path::Path;
use std::process::ExitCode;

use aegis_daemon::disk::Disk;
use aegis_daemon::grant::{DiskState, Grants};
use aegis_daemon::usb::UsbDevice;

/// The disk (not one of its partitions) and the USB device that a path in sysfs is in.
fn find(path: &Path) -> std::io::Result<(Disk, UsbDevice)> {
    let missing = std::io::ErrorKind::NotFound;
    let disk = path.ancestors().find(|p| p.join("diskseq").exists()).ok_or(missing)?;
    // Interfaces have no `devnum`.
    let device = disk.ancestors().find(|p| p.join("devnum").exists()).ok_or(missing)?;
    Ok((Disk::read(disk, device)?, UsbDevice::open_path(device)?))
}

fn main() -> ExitCode {
    let Some(devpath) = std::env::args().nth(1) else {
        eprintln!("usage: aegis-udev DEVPATH");
        return ExitCode::FAILURE;
    };
    let path = Path::new("/sys").join(devpath.trim_start_matches('/'));
    let (state, result) = match std::fs::canonicalize(&path).and_then(|path| find(&path)) {
        Ok((disk, device)) => {
            let state = Grants::default()
                .load(&device.key)
                .map_or(DiskState::Held, |grant| grant.for_disk(&disk));
            let result = match state {
                DiskState::Free => Ok(()),
                DiskState::Held | DiskState::ReadOnly => disk.set_read_only(true),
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
