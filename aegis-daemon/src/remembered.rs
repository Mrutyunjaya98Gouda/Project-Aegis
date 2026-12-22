//! Devices that are approved without asking.
//!
//! A device is recognised by everything it says about itself and by its port. All of that
//! can be copied by somebody who has had the device in hand, so this trades some
//! protection for comfort. Disks are still scanned each time.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aegis_common::device::{Access, Device};
use aegis_common::protocol::Remembered;
use sha2::{Digest, Sha256};

use crate::linux::Description;

pub const FILE: &str = "/var/lib/aegis/remembered.json";

pub struct Store {
    path: PathBuf,
    devices: Vec<Remembered>,
}

pub fn key(port: &str, description: &Description) -> String {
    let mut hash = Sha256::new();
    for part in [
        port.as_bytes(),
        &description.raw_descriptors,
        description.manufacturer.as_bytes(),
        description.product.as_bytes(),
        description.serial.as_bytes(),
    ] {
        // With the length, so that text cannot move from one part to the next.
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hex::encode(&hash.finalize()[..16])
}

impl Store {
    pub fn load(path: &Path) -> io::Result<Self> {
        let devices = match fs::read(path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Store { path: path.to_owned(), devices })
    }

    pub fn all(&self) -> &[Remembered] {
        &self.devices
    }

    pub fn access(&self, key: &str) -> Option<Access> {
        self.devices.iter().find(|d| d.key == key).map(|d| d.access)
    }

    fn save(&mut self, devices: Vec<Remembered>) -> io::Result<()> {
        let temporary = self.path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(&devices)?)?;
        file.sync_all()?;
        fs::rename(temporary, &self.path)?;
        self.devices = devices;
        Ok(())
    }

    pub fn add(&mut self, key: String, device: &Device, access: Access) -> io::Result<()> {
        let mut devices = self.devices.clone();
        devices.retain(|d| d.key != key);
        devices.push(Remembered {
            key,
            vendor_id: device.vendor_id,
            product_id: device.product_id,
            product: device.product.clone(),
            serial: device.serial.clone(),
            port: device.port.clone(),
            access,
        });
        self.save(devices)
    }

    /// Returns whether there was such a device.
    pub fn remove(&mut self, key: &str) -> io::Result<bool> {
        let mut devices = self.devices.clone();
        devices.retain(|d| d.key != key);
        let found = devices.len() < self.devices.len();
        if found {
            self.save(devices)?;
        }
        Ok(found)
    }
}
