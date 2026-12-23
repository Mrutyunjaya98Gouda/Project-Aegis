//! Switches devices on and off.

use std::fs;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};

use aegis_analysis::{Sample, changed_samples};
use aegis_common::config;
use aegis_common::descriptors::{Descriptors, clean_text};
use aegis_common::device::{Access, Outcome, ScanReport};
use anyhow::{Context, bail, ensure};
use nix::unistd::{Gid, Uid};

use crate::disk::{self, Disk, DiskIdentity};
use crate::grant::{Grant, Grants, Permission};
use crate::usb::{self, Key, UsbDevice};

const CLASS_STORAGE: &str = "08";
const CLASS_HUB: &str = "09";
/// How long to wait for a driver, and for the disks of a device.
const DRIVER_TIMEOUT: Duration = Duration::from_secs(10);
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const DISK_TIMEOUT: Duration = Duration::from_secs(30);
/// Disks of one device appear one after the other. No new one for this long means all.
const SETTLED: Duration = Duration::from_millis(1500);
const MAX_SCANS: usize = 4;

/// What a scan leaves behind, to recognise the same disks later.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub disks: Vec<(DiskIdentity, Vec<Sample>)>,
}

/// What a device says about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Description {
    pub raw_descriptors: Vec<u8>,
    pub manufacturer: String,
    pub product: String,
    pub serial: String,
}

/// Everything that the decisions in [`crate::guard`] need from the system. The tests have
/// another implementation.
pub trait System: Send + Sync + 'static {
    /// Returns whether a controller had let new devices in.
    fn deny_new_devices(&self) -> io::Result<bool>;
    /// The connected devices, and whether each is on.
    fn devices(&self) -> io::Result<Vec<(Key, bool)>>;
    fn describe(&self, key: &Key) -> io::Result<Description>;
    /// Also takes the grant away.
    fn switch_off(&self, key: &Key) -> io::Result<()>;
    fn switch_on_hub(&self, key: &Key) -> anyhow::Result<()>;
    /// For everything that is not a disk.
    fn switch_on(&self, key: &Key, description: &Description) -> anyhow::Result<()>;
    /// Switches a disk on for reading, scans it, and switches it off again.
    fn scan(&self, key: &Key, descriptors: &Descriptors) -> anyhow::Result<(ScanReport, Evidence)>;
    fn switch_on_disk(
        &self,
        key: &Key,
        description: &Description,
        descriptors: &Descriptors,
        access: Access,
        evidence: Option<&Evidence>,
    ) -> anyhow::Result<()>;
    /// Whether an approved disk is still the one that was approved.
    fn is_unchanged(&self, key: &Key) -> io::Result<bool>;
    /// Fails if a disk is mounted. Otherwise writes what is still in memory.
    fn prepare_eject(&self, key: &Key) -> anyhow::Result<()>;

    fn is_enforcing(&self) -> bool;
    fn set_enforcing(&self) -> io::Result<()>;
    fn permission(&self, key: &Key) -> Option<Permission>;
    fn trust(&self, key: &Key) -> io::Result<()>;
}

pub struct Linux {
    settings: config::Scan,
    /// The account that scans run as.
    scanner: (Uid, Gid),
    grants: Grants,
    /// Authorizing a device depends on a setting of its controller, so one at a time.
    authorizing: Mutex<()>,
    scans: Mutex<usize>,
    scan_ended: Condvar,
}

/// A scan that takes part in the limit. Dropping it makes room for the next one.
struct ScanSlot<'a>(&'a Linux);

impl Drop for ScanSlot<'_> {
    fn drop(&mut self) {
        *lock(&self.0.scans) -= 1;
        self.0.scan_ended.notify_one();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait_until(
    timeout: Duration,
    mut condition: impl FnMut() -> io::Result<bool>,
) -> anyhow::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if condition()? {
            return Ok(true);
        }
        if Instant::now() > deadline {
            return Ok(false);
        }
        sleep(Duration::from_millis(50));
    }
}

impl Linux {
    pub fn new(settings: config::Scan, scanner: (Uid, Gid)) -> Self {
        Linux {
            settings,
            scanner,
            grants: Grants::default(),
            authorizing: Mutex::new(()),
            scans: Mutex::new(0),
            scan_ended: Condvar::new(),
        }
    }

    fn scan_slot(&self) -> ScanSlot<'_> {
        let mut running = lock(&self.scans);
        while *running >= MAX_SCANS {
            running = self.scan_ended.wait(running).unwrap_or_else(PoisonError::into_inner);
        }
        *running += 1;
        ScanSlot(self)
    }

    /// Switches a device on for one class of interfaces and one of some drivers.
    ///
    /// Linux offers a device to every driver as soon as it is authorized, and a device can
    /// ask for a certain driver by its vendor and product number. So its interfaces stay
    /// off until the kernel's own view of them has been checked.
    fn attach(&self, device: &UsbDevice, class: &str, drivers: &[&str]) -> anyhow::Result<()> {
        device.wait_until_known(SETUP_TIMEOUT)?;
        let _one_at_a_time = lock(&self.authorizing);
        usb::set_interface_default(device, false)?;
        let authorized = device.write("authorized", "1");
        // Restored even after an error. An approval of another device depends on it.
        usb::set_interface_default(device, true)?;
        authorized?;
        let interfaces = device.interfaces()?;
        ensure!(!interfaces.is_empty(), "the device has no active configuration");
        for interface in &interfaces {
            ensure!(
                device.read(&format!("{interface}/bInterfaceClass"))? == class,
                "interface {interface} is not what the device said before"
            );
        }
        for interface in &interfaces {
            device.write(&format!("{interface}/authorized"), "1")?;
            self.bind(device, interface, drivers)?;
        }
        Ok(())
    }

    fn bind(&self, device: &UsbDevice, interface: &str, drivers: &[&str]) -> anyhow::Result<()> {
        let is_bound = || device.path.join(interface).join("driver").exists();
        let mut problem = String::from("it is not loaded");
        for driver in drivers {
            // udev loads the driver when it sees the interface.
            if !wait_until(DRIVER_TIMEOUT, || Ok(usb::driver_exists(driver)))? {
                continue;
            }
            // This fails if the driver does not want the interface, or has it already.
            let result = usb::bind(driver, interface);
            if is_bound() {
                return Ok(());
            }
            if let Err(e) = result {
                problem = format!("{driver}: {e}");
            }
        }
        bail!("no driver accepts interface {interface}, {problem}")
    }

    /// Switches a storage device on and write-protects its disks.
    fn attach_disks(
        &self,
        device: &UsbDevice,
        descriptors: &Descriptors,
    ) -> anyhow::Result<Vec<Disk>> {
        let speaks_uas = descriptors.interfaces.iter().any(|i| i.protocol == 0x62);
        let drivers: &[&str] = if speaks_uas { &["uas", "usb-storage"] } else { &["usb-storage"] };
        self.attach(device, CLASS_STORAGE, drivers)?;
        let deadline = Instant::now() + DISK_TIMEOUT;
        let mut found: Vec<Disk> = Vec::new();
        let mut last_change = Instant::now();
        loop {
            device.is_authorized().context("the device was removed")?;
            let now = disk::disks(&device.path)?;
            if now != found {
                last_change = Instant::now();
                let mut new = now.iter().filter(|disk| !found.contains(disk));
                match new.try_for_each(|disk| disk.set_read_only(true)) {
                    Ok(()) => found = now,
                    // Linux shows a disk for a moment before anybody can open it.
                    Err(e) if disk::is_not_ready(&e) && Instant::now() < deadline => {}
                    Err(e) => return Err(e).context("the disk cannot be write-protected"),
                }
            }
            let settled = !found.is_empty() && last_change.elapsed() > SETTLED;
            if settled && !disk::has_unfinished_units(&device.path)? {
                return Ok(found);
            }
            ensure!(Instant::now() < deadline, "no usable disk appeared");
            sleep(Duration::from_millis(50));
        }
    }

    fn scan_disks(
        &self,
        device: &UsbDevice,
        descriptors: &Descriptors,
    ) -> anyhow::Result<(ScanReport, Evidence)> {
        let disks = self.attach_disks(device, descriptors)?;
        let mut evidence = Evidence { disks: Vec::new() };
        let mut total: Option<ScanReport> = None;
        for disk in &disks {
            let result = aegis_analysis::worker::run(
                disk.open()?,
                disk.identity.bytes,
                &self.settings,
                self.scanner,
            )?;
            evidence.disks.push((disk.identity.clone(), result.samples));
            total = Some(match total {
                None => result.report,
                Some(before) => combine(before, result.report),
            });
        }
        // Another disk, or another card in a reader, would not have been scanned.
        ensure!(disk::disks(&device.path)? == disks, "the disks changed during the scan");
        Ok((total.context("no usable disk appeared")?, evidence))
    }

    fn check_descriptors(device: &UsbDevice, description: &Description) -> anyhow::Result<()> {
        let fresh = device.fresh_descriptors().context("the device does not describe itself")?;
        ensure!(
            fresh == description.raw_descriptors && device.descriptors()? == fresh,
            "the device describes itself differently than before"
        );
        Ok(())
    }

    fn attach_checked_disks(
        &self,
        device: &UsbDevice,
        descriptors: &Descriptors,
        access: Access,
        evidence: Option<&Evidence>,
    ) -> anyhow::Result<()> {
        let disks = self.attach_disks(device, descriptors)?;
        if let Some(evidence) = evidence {
            let same = disks.len() == evidence.disks.len()
                && disks.iter().zip(&evidence.disks).all(|(disk, (id, _))| disk.identity == *id);
            ensure!(same, "the device has other disks than during the scan");
            for (disk, (_, samples)) in disks.iter().zip(&evidence.disks) {
                let changed = changed_samples(&disk.open()?, samples)?;
                ensure!(changed == 0, "the disk shows other data than during the scan");
            }
        }
        self.grants.save(&Grant {
            key: device.key.clone(),
            permission: Permission::Approved(access),
            disks: disks.iter().map(|disk| (disk.identity.clone(), disk.sequence)).collect(),
        })?;
        for disk in &disks {
            if access == Access::ReadWrite {
                disk.set_read_only(false)?;
            }
            disk.announce()?;
        }
        device.announce(true)?;
        Ok(())
    }

    /// Runs `action`, and switches the device off again if it fails.
    fn or_switch_off(
        &self,
        key: &Key,
        action: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        action().inspect_err(|_| {
            if let Err(e) = self.switch_off(key) {
                tracing::error!(port = key.port, "could not switch a device off: {e}");
            }
        })
    }
}

/// One report for two disks. The worse outcome counts.
fn combine(a: ScanReport, b: ScanReport) -> ScanReport {
    let rank = |outcome| match outcome {
        Outcome::Clean => 0,
        Outcome::Partial => 1,
        Outcome::Failed => 2,
        Outcome::Findings => 3,
    };
    ScanReport {
        outcome: if rank(a.outcome) >= rank(b.outcome) { a.outcome } else { b.outcome },
        bytes_total: a.bytes_total.saturating_add(b.bytes_total),
        bytes_read: a.bytes_read.saturating_add(b.bytes_read),
        findings: a.findings.into_iter().chain(b.findings).collect(),
        error: if a.error.is_empty() { b.error } else { a.error },
    }
}

impl System for Linux {
    fn deny_new_devices(&self) -> io::Result<bool> {
        usb::deny_new_devices()
    }

    fn devices(&self) -> io::Result<Vec<(Key, bool)>> {
        Ok(usb::devices()?
            .into_iter()
            .filter_map(|device| Some((device.key.clone(), device.is_authorized().ok()?)))
            .collect())
    }

    fn describe(&self, key: &Key) -> io::Result<Description> {
        let device = UsbDevice::reopen(key)?;
        // A device does not need to have any of these.
        let text = |name| clean_text(&device.read(name).unwrap_or_default());
        Ok(Description {
            raw_descriptors: device.descriptors()?,
            manufacturer: text("manufacturer"),
            product: text("product"),
            serial: text("serial"),
        })
    }

    fn switch_off(&self, key: &Key) -> io::Result<()> {
        // First, so that a disk that comes back in between is protected.
        let removed = self.grants.remove(key);
        let device = match UsbDevice::reopen(key) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return removed, // unplugged
            other => other?,
        };
        let result = device.write("authorized", "0").and_then(|()| device.is_authorized());
        // Closes its node again. The device is off already, so a failure changes little.
        let _ = device.announce(false);
        match result {
            Ok(false) => removed,
            Ok(true) => Err(io::Error::other("the device is still on")),
            Err(_) if !device.path.exists() => removed,
            Err(e) => Err(e),
        }
    }

    fn switch_on_hub(&self, key: &Key) -> anyhow::Result<()> {
        self.or_switch_off(key, || {
            let device = UsbDevice::reopen(key)?;
            self.attach(&device, CLASS_HUB, &["hub"])?;
            self.grants.save(&Grant {
                key: key.clone(),
                permission: Permission::Approved(Access::Full),
                disks: Vec::new(),
            })?;
            device.announce(true)?;
            Ok(())
        })
    }

    fn switch_on(&self, key: &Key, description: &Description) -> anyhow::Result<()> {
        self.or_switch_off(key, || {
            let device = UsbDevice::reopen(key)?;
            Self::check_descriptors(&device, description)?;
            self.grants.save(&Grant {
                key: key.clone(),
                permission: Permission::Approved(Access::Full),
                disks: Vec::new(),
            })?;
            device.wait_until_known(SETUP_TIMEOUT)?;
            let _one_at_a_time = lock(&self.authorizing);
            // A daemon that was killed in `attach` may have left this off.
            usb::set_interface_default(&device, true)?;
            device.write("authorized", "1")?;
            ensure!(device.is_authorized()?, "the kernel did not accept the device");
            device.announce(true)?;
            Ok(())
        })
    }

    fn scan(&self, key: &Key, descriptors: &Descriptors) -> anyhow::Result<(ScanReport, Evidence)> {
        let _slot = self.scan_slot();
        let device = UsbDevice::reopen(key).context("the device was removed")?;
        let result = self.scan_disks(&device, descriptors);
        self.switch_off(key).context("the device could not be switched off after the scan")?;
        result
    }

    fn switch_on_disk(
        &self,
        key: &Key,
        description: &Description,
        descriptors: &Descriptors,
        access: Access,
        evidence: Option<&Evidence>,
    ) -> anyhow::Result<()> {
        self.or_switch_off(key, || {
            let device = UsbDevice::reopen(key).context("the device was removed")?;
            Self::check_descriptors(&device, description)?;
            self.attach_checked_disks(&device, descriptors, access, evidence)
        })
    }

    fn is_unchanged(&self, key: &Key) -> io::Result<bool> {
        let device = UsbDevice::reopen(key)?;
        let Some(grant) = self.grants.load(key) else { return Ok(false) };
        let now: Vec<_> =
            disk::disks(&device.path)?.into_iter().map(|d| (d.identity, d.sequence)).collect();
        Ok(now == grant.disks)
    }

    fn prepare_eject(&self, key: &Key) -> anyhow::Result<()> {
        let device = UsbDevice::reopen(key)?;
        for disk in disk::disks(&device.path)? {
            disk.check_unused()
                .with_context(|| format!("{} is in use, unmount it first", disk.name))?;
            disk.flush()?;
        }
        Ok(())
    }

    fn is_enforcing(&self) -> bool {
        self.grants.is_enforcing()
    }

    fn set_enforcing(&self) -> io::Result<()> {
        self.grants.set_enforcing()
    }

    fn permission(&self, key: &Key) -> Option<Permission> {
        self.grants.load(key).map(|grant| grant.permission)
    }

    fn trust(&self, key: &Key) -> io::Result<()> {
        let permission = Permission::Trusted;
        self.grants.save(&Grant { key: key.clone(), permission, disks: Vec::new() })
    }
}

/// Whether this kernel has what [`disk`] needs.
pub fn check_kernel() -> anyhow::Result<()> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let mut numbers = release.split(['.', '-']).map(|n| n.trim().parse::<u32>().unwrap_or(0));
    let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
    ensure!(version >= (5, 15), "Aegis needs Linux 5.15 or newer, this is {}", release.trim());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn linux(run: &Path) -> Linux {
        let account = (Uid::from_raw(1), Gid::from_raw(1));
        let grants = Grants::in_directory(run);
        Linux { grants, ..Linux::new(config::Scan::default(), account) }
    }

    fn report(outcome: Outcome, error: &str) -> ScanReport {
        let (bytes_total, bytes_read) = (u64::MAX, 5);
        ScanReport { outcome, bytes_total, bytes_read, findings: vec![], error: error.into() }
    }

    #[test]
    fn the_worst_disk_decides() {
        let all = [Outcome::Clean, Outcome::Partial, Outcome::Failed, Outcome::Findings];
        for (i, a) in all.into_iter().enumerate() {
            for (j, b) in all.into_iter().enumerate() {
                let both = combine(report(a, ""), report(b, "b"));
                assert_eq!(both.outcome, all[i.max(j)]);
                assert_eq!((both.bytes_total, both.bytes_read), (u64::MAX, 10));
                assert_eq!(both.error, "b");
            }
        }
        assert_eq!(combine(report(Outcome::Failed, "a"), report(Outcome::Failed, "b")).error, "a");
    }

    #[test]
    fn waiting_ends() {
        let mut calls = 0;
        let third = wait_until(Duration::from_secs(60), || {
            calls += 1;
            Ok(calls == 3)
        });
        assert!(third.unwrap());
        assert!(!wait_until(Duration::ZERO, || Ok(false)).unwrap());
        assert!(wait_until(Duration::ZERO, || Err(io::ErrorKind::NotFound.into())).is_err());
    }

    #[test]
    fn only_a_few_scans_run_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let linux = linux(dir.path());
        let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..3 * MAX_SCANS {
                scope.spawn(|| {
                    let _slot = linux.scan_slot();
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    sleep(Duration::from_millis(20));
                    running.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert_eq!(most.into_inner(), MAX_SCANS);
        assert_eq!(*lock(&linux.scans), 0);
    }

    #[test]
    fn nothing_is_done_with_a_device_that_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let linux = linux(dir.path());
        let key = Key { port: "99-1".into(), devnum: 1, inode: 1 };
        let description = Description {
            raw_descriptors: vec![],
            manufacturer: String::new(),
            product: String::new(),
            serial: String::new(),
        };
        let descriptors = Descriptors { class: 0, vendor_id: 1, product_id: 1, interfaces: vec![] };
        linux.trust(&key).unwrap();
        assert_eq!(linux.permission(&key), Some(Permission::Trusted));
        assert!(linux.describe(&key).is_err() && linux.is_unchanged(&key).is_err());
        assert!(linux.prepare_eject(&key).is_err());
        // A failed attempt also takes the permission away.
        assert!(linux.switch_on_hub(&key).is_err());
        assert_eq!(linux.permission(&key), None);
        assert!(linux.switch_on(&key, &description).is_err());
        assert!(linux.scan(&key, &descriptors).is_err());
        let access = Access::ReadOnly;
        assert!(linux.switch_on_disk(&key, &description, &descriptors, access, None).is_err());
        linux.trust(&key).unwrap();
        linux.switch_off(&key).unwrap();
        assert_eq!(linux.permission(&key), None);
        assert!(!linux.is_enforcing());
        linux.set_enforcing().unwrap();
        assert!(linux.is_enforcing());
    }
}
