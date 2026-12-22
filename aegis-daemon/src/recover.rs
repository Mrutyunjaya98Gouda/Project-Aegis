//! Brings back the normal behaviour of USB. This works without the daemon.

use std::path::Path;
use std::time::Duration;

use aegis_common::protocol::{Request, SOCKET, call};
use anyhow::{Context, ensure};

use crate::grant::Grants;
use crate::usb;

/// With `connected`, devices that are off now are switched on as well.
pub fn recover(connected: bool) -> anyhow::Result<()> {
    ensure!(nix::unistd::geteuid().is_root(), "only root can do this");
    // It would undo all of this within two seconds.
    ensure!(
        call(Path::new(SOCKET), &Request::Status, Duration::from_secs(2)).is_err(),
        "Aegis is running. Stop it first: systemctl stop aegis"
    );
    Grants::default().clear().context("cannot remove the state in /run/aegis")?;
    usb::allow_new_devices().context("cannot change the settings of the USB controllers")?;
    if connected {
        for device in usb::devices()? {
            if !device.is_authorized()? {
                device.write("authorized", "1").with_context(|| device.key.port.clone())?;
                println!(
                    "Switched on: {} {}",
                    device.key.port,
                    device.read("product").unwrap_or_default()
                );
            }
        }
    }
    Ok(())
}
