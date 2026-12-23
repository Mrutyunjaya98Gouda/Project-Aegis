//! The decisions, with a system that only exists in memory.

use std::collections::HashSet;
use std::io;
use std::sync::mpsc::{Receiver, Sender, channel};

use anyhow::bail;

use super::*;

/// The descriptors of a device with one configuration.
fn descriptors_of(class: u8, interfaces: &[(u8, u8, u8)]) -> Vec<u8> {
    let mut raw = vec![18, 1, 0, 2, class, 0, 0, 64, 1, 2, 3, 4, 0, 0, 0, 0, 0, 1];
    raw.extend([9, 2, 9 + 9 * interfaces.len() as u8, 0, interfaces.len() as u8, 1, 0, 0x80, 50]);
    for (class, subclass, protocol) in interfaces {
        raw.extend([9, 4, 0, 0, 0, *class, *subclass, *protocol, 0]);
    }
    raw
}

const DISK: (u8, u8, u8) = (8, 6, 0x50);
const KEYBOARD: (u8, u8, u8) = (3, 1, 1);

type ScanResult = anyhow::Result<(ScanReport, Evidence)>;

#[derive(Default)]
struct World {
    devices: BTreeMap<Key, (bool, Description)>,
    permissions: HashMap<Key, Permission>,
    enforcing: bool,
    let_in: bool,
    /// Devices with another disk or card than before.
    changed: HashSet<Key>,
    in_use: bool,
    fail_switch_on: bool,
    fail_switch_off: bool,
    /// Still listed, but already unplugged when somebody looks closer.
    vanishing: bool,
    /// Every disk that was ever switched on for writing or reading by an approval.
    accesses: Vec<(Key, Access)>,
}

/// Shared with the test, which plugs devices in and decides when a scan ends.
#[derive(Clone, Default)]
struct Fake {
    world: Arc<Mutex<World>>,
    scans: Arc<Mutex<Option<Receiver<ScanResult>>>>,
    /// If set, a disk is only written out once the test says so.
    flush: Arc<Mutex<Option<Receiver<()>>>>,
}

impl Fake {
    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    fn switch(&self, key: &Key, on: bool) -> anyhow::Result<()> {
        match self.world().devices.get_mut(key) {
            Some(device) => device.0 = on,
            None => bail!("the device was removed"),
        }
        Ok(())
    }

    fn switch_on_as(&self, key: &Key, access: Access) -> anyhow::Result<()> {
        if self.world().fail_switch_on {
            bail!("the device describes itself differently than before");
        }
        self.switch(key, true)?;
        let mut world = self.world();
        world.permissions.insert(key.clone(), Permission::Approved(access));
        world.accesses.push((key.clone(), access));
        Ok(())
    }
}

impl System for Fake {
    fn deny_new_devices(&self) -> io::Result<bool> {
        Ok(std::mem::take(&mut self.world().let_in))
    }
    fn devices(&self) -> io::Result<Vec<(Key, bool)>> {
        Ok(self.world().devices.iter().map(|(key, (on, _))| (key.clone(), *on)).collect())
    }
    fn describe(&self, key: &Key) -> io::Result<Description> {
        let world = self.world();
        let device = world.devices.get(key).filter(|_| !world.vanishing);
        device.map(|d| d.1.clone()).ok_or(io::ErrorKind::NotFound.into())
    }
    fn switch_off(&self, key: &Key) -> io::Result<()> {
        if self.world().fail_switch_off {
            return Err(io::Error::other("the device is still on"));
        }
        self.world().permissions.remove(key);
        let _ = self.switch(key, false);
        Ok(())
    }
    fn switch_on_hub(&self, key: &Key) -> anyhow::Result<()> {
        self.switch_on_as(key, Access::Full)
    }
    fn switch_on(&self, key: &Key, _: &Description) -> anyhow::Result<()> {
        self.switch_on_as(key, Access::Full)
    }
    fn scan(&self, key: &Key, _: &Descriptors) -> ScanResult {
        self.switch(key, true)?;
        let result = match &*self.scans.lock().unwrap() {
            Some(results) => results.recv().unwrap(),
            None => scanned(Outcome::Clean),
        };
        self.switch_off(key)?;
        result
    }
    fn switch_on_disk(
        &self,
        key: &Key,
        _: &Description,
        _: &Descriptors,
        access: Access,
        _: Option<&Evidence>,
    ) -> anyhow::Result<()> {
        self.switch_on_as(key, access)
    }
    fn is_unchanged(&self, key: &Key) -> io::Result<bool> {
        Ok(!self.world().changed.contains(key))
    }
    fn prepare_eject(&self, _: &Key) -> anyhow::Result<()> {
        if self.world().in_use {
            bail!("sda is in use, unmount it first");
        }
        if let Some(wait) = &*self.flush.lock().unwrap() {
            wait.recv().unwrap();
        }
        Ok(())
    }
    fn is_enforcing(&self) -> bool {
        self.world().enforcing
    }
    fn set_enforcing(&self) -> io::Result<()> {
        self.world().enforcing = true;
        Ok(())
    }
    fn permission(&self, key: &Key) -> Option<Permission> {
        self.world().permissions.get(key).copied()
    }
    fn trust(&self, key: &Key) -> io::Result<()> {
        self.world().permissions.insert(key.clone(), Permission::Trusted);
        Ok(())
    }
}

fn scanned(outcome: Outcome) -> ScanResult {
    let findings = match outcome {
        Outcome::Findings => vec![aegis_common::device::Finding {
            rule: "Bad".into(),
            description: String::new(),
            offset: 7,
        }],
        _ => Vec::new(),
    };
    let report =
        ScanReport { outcome, bytes_total: 10, bytes_read: 10, findings, error: String::new() };
    Ok((report, Evidence { disks: Vec::new() }))
}

struct Test {
    fake: Fake,
    guard: Arc<Guard>,
    dir: tempfile::TempDir,
    next: u64,
}

fn person(uid: u32) -> Person {
    Person { uid, name: "someone".into() }
}

impl Test {
    /// A machine without devices.
    fn new() -> Self {
        let test = Self::stopped(Fake::default());
        test.guard.start().unwrap();
        test
    }

    fn stopped(fake: Fake) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let audit = Audit::new(&dir.path().join("audit.jsonl"), dir.path(), u64::MAX);
        let store = Store::load(&dir.path().join("remembered.json")).unwrap();
        let guard = Guard::new(Box::new(fake.clone()), Policy::default(), 1, audit, store);
        Test { fake, guard, dir, next: 1 }
    }

    /// Makes every scan wait until the test sends its result.
    fn control_scans(&self) -> Sender<ScanResult> {
        let (send, receive) = channel();
        *self.fake.scans.lock().unwrap() = Some(receive);
        send
    }

    fn insert(&mut self, port: &str, on: bool, raw_descriptors: Vec<u8>) -> Key {
        let key = Key { port: port.into(), devnum: self.next as u32, inode: self.next };
        self.next += 1;
        let description = Description {
            raw_descriptors,
            manufacturer: "Maker".into(),
            product: "Thing".into(),
            serial: "1".into(),
        };
        self.fake.world().devices.insert(key.clone(), (on, description));
        key
    }

    fn plug(&mut self, class: u8, interfaces: &[(u8, u8, u8)]) -> Key {
        let key = self.insert("1-1", false, descriptors_of(class, interfaces));
        self.guard.update().unwrap();
        key
    }

    fn unplug(&self, key: &Key) {
        self.fake.world().devices.remove(key);
        self.guard.update().unwrap();
    }

    fn device(&self) -> Device {
        let [device] = &self.guard.devices()[..] else { panic!("not exactly one device") };
        device.clone()
    }

    /// Waits until no device is busy.
    fn settled(&self) -> Device {
        for _ in 0..1000 {
            if self.guard.devices().iter().all(|d| d.status != Status::Busy) {
                return self.device();
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("the device is still busy");
    }

    fn is_on(&self, key: &Key) -> bool {
        self.fake.world().devices[key].0
    }

    /// Waits until the scan of a device has begun.
    fn wait_for_scan(&self, key: &Key) {
        while !self.is_on(key) {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn events(&self) -> Vec<String> {
        self.guard.audit_log(100).into_iter().rev().map(|e| e.event).collect()
    }

    fn approve(&self, access: Access) -> Answer<Device> {
        self.guard.approve(&self.device().id, access, false, false, &person(1000))
    }
}

#[test]
fn a_clean_disk_waits_and_is_off() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    let device = test.settled();
    assert_eq!(device.status, Status::Waiting);
    assert_eq!(device.scan.unwrap().outcome, Outcome::Clean);
    assert!(!test.is_on(&key));
    assert_eq!(test.events()[2..], ["device_connected", "scan_finished"]);
}

#[test]
fn whatever_is_not_clean_needs_an_accepted_risk() {
    for (result, reason) in [
        (scanned(Outcome::Findings), "found Bad"),
        (scanned(Outcome::Failed), "could not be scanned"),
        (Err(anyhow::anyhow!("no driver")), "no driver"),
    ] {
        let mut test = Test::new();
        test.control_scans().send(result).unwrap();
        let key = test.plug(0, &[DISK]);
        let device = test.settled();
        assert_eq!(device.status, Status::Quarantined);
        assert!(device.reason.contains(reason), "{}", device.reason);
        assert!(test.approve(Access::ReadOnly).unwrap_err().contains("quarantine"));
        assert!(!test.is_on(&key));
        // Not even root can have it remembered.
        let remember = test.guard.approve(&device.id, Access::ReadOnly, true, true, &person(0));
        assert!(remember.is_err());
        // Blocking it does not make it harmless.
        test.guard.block(&device.id, &person(1000)).unwrap();
        assert!(test.approve(Access::ReadOnly).is_err());
        test.guard.approve(&device.id, Access::ReadOnly, true, false, &person(1000)).unwrap();
        assert!(test.is_on(&key));
    }
}

#[test]
fn a_partial_scan_waits_like_a_clean_one_but_says_so() {
    let mut test = Test::new();
    test.control_scans().send(scanned(Outcome::Partial)).unwrap();
    test.plug(0, &[DISK]);
    let device = test.settled();
    assert_eq!(device.status, Status::Waiting);
    assert_eq!(device.scan.unwrap().outcome, Outcome::Partial);
}

#[test]
fn suspicious_devices_are_not_scanned() {
    for (raw, kind) in [
        (descriptors_of(0, &[DISK, KEYBOARD]), Kind::Disguised),
        (vec![1, 2, 3], Kind::Malformed),
        (vec![], Kind::Malformed),
    ] {
        let mut test = Test::new();
        let key = test.insert("1-1", false, raw);
        test.guard.update().unwrap();
        let device = test.device();
        assert_eq!((device.kind, device.status), (kind, Status::Quarantined));
        assert!(!test.is_on(&key));
        assert!(test.approve(Access::Full).is_err());
        assert_eq!(test.events()[3], "device_quarantined");
    }
}

#[test]
fn a_keyboard_waits_for_a_person() {
    let mut test = Test::new();
    let key = test.plug(0, &[KEYBOARD]);
    assert_eq!(test.device().status, Status::Waiting);
    assert!(!test.is_on(&key));
    assert!(test.approve(Access::ReadOnly).is_err(), "a keyboard is not a disk");
    let device = test.approve(Access::Full).unwrap();
    assert_eq!((device.status, device.access), (Status::Approved, Some(Access::Full)));
    assert!(test.is_on(&key));
    assert_eq!(test.guard.audit_log(1)[0].actor, "someone (uid 1000)");
    assert!(test.approve(Access::Full).unwrap_err().contains("on already"));
}

#[test]
fn hubs_are_switched_on_unless_the_settings_say_no() {
    let mut test = Test::new();
    let key = test.plug(9, &[(9, 0, 0)]);
    assert_eq!(test.settled().status, Status::Approved);
    assert!(test.is_on(&key));

    let mut test = Test::stopped(Fake::default());
    Arc::get_mut(&mut test.guard).unwrap().policy.allow_hubs = false;
    test.guard.start().unwrap();
    let key = test.plug(9, &[(9, 0, 0)]);
    assert_eq!(test.settled().status, Status::Waiting);
    assert!(!test.is_on(&key));
    test.approve(Access::Full).unwrap();
}

#[test]
fn a_decision_cannot_reach_the_next_device_in_the_port() {
    let mut test = Test::new();
    let first = test.plug(0, &[KEYBOARD]);
    let id = test.device().id;
    // It is replaced before the daemon looks again.
    test.fake.world().devices.remove(&first);
    let second = test.plug(0, &[KEYBOARD]);
    assert!(test.guard.approve(&id, Access::Full, true, false, &person(0)).is_err());
    assert!(!test.is_on(&second));
    assert_ne!(test.device().id, id);
    assert_eq!(test.events()[2..], ["device_connected", "device_removed", "device_connected"]);
}

#[test]
fn a_disk_removed_during_its_scan_leaves_no_result() {
    let mut test = Test::new();
    let results = test.control_scans();
    let key = test.plug(0, &[DISK]);
    test.wait_for_scan(&key);
    test.unplug(&key);
    assert!(test.guard.devices().is_empty());
    let next = test.plug(0, &[DISK]);
    // The late result of the first disk must not count for the second one.
    results.send(scanned(Outcome::Clean)).unwrap();
    thread::sleep(Duration::from_millis(100));
    assert_eq!(test.device().status, Status::Busy);
    results.send(scanned(Outcome::Findings)).unwrap();
    assert_eq!(test.settled().status, Status::Quarantined);
    assert!(!test.is_on(&next));
}

#[test]
fn blocking_wins_over_a_running_scan() {
    let mut test = Test::new();
    let results = test.control_scans();
    let key = test.plug(0, &[DISK]);
    test.wait_for_scan(&key);
    let id = test.device().id;
    assert!(test.approve(Access::ReadOnly).unwrap_err().contains("being scanned"));
    assert!(test.guard.rescan(&id, &person(1000)).is_err());
    test.guard.block(&id, &person(1000)).unwrap();
    assert!(!test.is_on(&key));
    // The scan was just about to switch it on when it was blocked.
    test.fake.switch(&key, true).unwrap();
    test.guard.update().unwrap();
    assert!(!test.is_on(&key));
    results.send(scanned(Outcome::Clean)).unwrap();
    assert_eq!(test.settled().status, Status::Blocked);
    assert!(!test.is_on(&key));
}

#[test]
fn a_failed_approval_leaves_the_device_in_quarantine() {
    let mut test = Test::new();
    test.plug(0, &[DISK]);
    test.settled();
    test.fake.world().fail_switch_on = true;
    assert!(test.approve(Access::ReadOnly).unwrap_err().contains("differently"));
    let device = test.device();
    assert_eq!(device.status, Status::Quarantined);
    assert_eq!(test.events().last().unwrap(), "approval_failed");
    // The next attempt needs an accepted risk, or a new scan.
    test.fake.world().fail_switch_on = false;
    assert!(test.approve(Access::ReadOnly).is_err());
    test.guard.rescan(&device.id, &person(1000)).unwrap();
    test.settled();
    test.approve(Access::ReadOnly).unwrap();
}

#[test]
fn nothing_is_approved_without_an_entry_in_the_audit_log() {
    let mut test = Test::new();
    let key = test.plug(0, &[KEYBOARD]);
    // The temporary name of the head is taken by a directory.
    let obstacle = test.dir.path().join("audit.jsonl.head.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    assert!(test.approve(Access::Full).unwrap_err().contains("audit log"));
    assert!(!test.is_on(&key));
    assert_eq!(test.device().status, Status::Waiting);
    assert_eq!(test.guard.status().warnings.len(), 1);
    std::fs::remove_dir(&obstacle).unwrap();
    test.approve(Access::Full).unwrap();
}

#[test]
fn ejecting_respects_a_mounted_disk() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    let id = test.settled().id;
    assert!(test.guard.eject(&id, &person(1000)).unwrap_err().contains("off already"));
    test.approve(Access::ReadWrite).unwrap();
    test.fake.world().in_use = true;
    assert!(test.guard.eject(&id, &person(1000)).is_err());
    assert!(test.guard.rescan(&id, &person(1000)).is_err());
    assert!(test.is_on(&key));
    test.fake.world().in_use = false;
    assert_eq!(test.guard.eject(&id, &person(1000)).unwrap().status, Status::Ejected);
    assert!(!test.is_on(&key));
}

#[test]
fn another_card_is_scanned_again() {
    let mut test = Test::new();
    let results = test.control_scans();
    results.send(scanned(Outcome::Clean)).unwrap();
    let key = test.plug(0, &[DISK]);
    test.settled();
    test.approve(Access::ReadWrite).unwrap();
    test.guard.update().unwrap();
    assert_eq!(test.device().status, Status::Approved);
    test.fake.world().changed.insert(key.clone());
    test.guard.update().unwrap();
    assert_eq!(test.device().status, Status::Busy);
    results.send(scanned(Outcome::Findings)).unwrap();
    assert_eq!(test.settled().status, Status::Quarantined);
    assert!(!test.is_on(&key));
}

#[test]
fn a_remembered_disk_is_still_scanned() {
    let mut test = Test::new();
    let results = test.control_scans();
    results.send(scanned(Outcome::Clean)).unwrap();
    let key = test.plug(0, &[DISK]);
    let id = test.settled().id;
    let remember = |uid| test.guard.approve(&id, Access::ReadOnly, false, true, &person(uid));
    assert!(remember(1000).unwrap_err().contains("only root"));
    remember(0).unwrap();
    test.unplug(&key);
    results.send(scanned(Outcome::Clean)).unwrap();
    let key = test.plug(0, &[DISK]);
    for _ in 0..200 {
        if test.settled().status == Status::Approved {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(test.device().access, Some(Access::ReadOnly));
    test.unplug(&key);
    results.send(scanned(Outcome::Findings)).unwrap();
    test.plug(0, &[DISK]);
    assert_eq!(test.settled().status, Status::Quarantined);
    // After it is forgotten, a clean one waits again.
    let stored = test.guard.remembered()[0].key.clone();
    assert!(test.guard.forget(&stored, &person(1000)).is_err());
    test.guard.forget(&stored, &person(0)).unwrap();
    assert!(test.guard.forget(&stored, &person(0)).is_err());
}

#[test]
fn a_remembered_keyboard_works_in_its_port_only() {
    let mut test = Test::new();
    let key = test.plug(0, &[KEYBOARD]);
    test.guard.approve(&test.device().id, Access::Full, false, true, &person(0)).unwrap();
    test.unplug(&key);
    let key = test.insert("1-2", false, descriptors_of(0, &[KEYBOARD]));
    test.guard.update().unwrap();
    assert_eq!(test.settled().status, Status::Waiting);
    test.unplug(&key);
    test.plug(0, &[KEYBOARD]);
    assert_eq!(test.settled().status, Status::Approved);
}

#[test]
fn the_first_start_trusts_what_is_there() {
    let mut test = Test::stopped(Fake::default());
    let keyboard = test.insert("1-1", true, descriptors_of(0, &[KEYBOARD]));
    test.guard.start().unwrap();
    assert_eq!(test.device().status, Status::Trusted);
    assert!(test.is_on(&keyboard));
    assert!(test.approve(Access::Full).is_err());
    // It can still be blocked.
    test.guard.block(&test.device().id, &person(1000)).unwrap();
    assert!(!test.is_on(&keyboard));
}

#[test]
fn a_restart_keeps_decisions_and_nothing_else() {
    let fake = Fake::default();
    let mut test = Test::stopped(fake.clone());
    fake.world().enforcing = true;
    let approved = test.insert("1-1", true, descriptors_of(0, &[DISK]));
    let interrupted = test.insert("1-2", true, descriptors_of(0, &[KEYBOARD]));
    let waiting = test.insert("1-3", false, descriptors_of(0, &[KEYBOARD]));
    let read_only = Permission::Approved(Access::ReadOnly);
    fake.world().permissions.insert(approved.clone(), read_only);
    test.guard.start().unwrap();
    let devices = test.guard.devices();
    assert_eq!((devices[0].status, devices[0].access), (Status::Approved, Some(Access::ReadOnly)));
    assert_eq!((devices[1].status, devices[2].status), (Status::Waiting, Status::Waiting));
    assert!(test.is_on(&approved) && !test.is_on(&interrupted) && !test.is_on(&waiting));
}

#[test]
fn changes_by_others_are_undone_and_recorded() {
    let mut test = Test::new();
    let key = test.plug(0, &[KEYBOARD]);
    test.fake.switch(&key, true).unwrap();
    test.fake.world().let_in = true;
    test.guard.update().unwrap();
    assert!(!test.is_on(&key));
    assert_eq!(test.events()[3..], ["protection_restored", "device_switched_off_again"]);
    // The other way round, the device counts as off.
    test.approve(Access::Full).unwrap();
    test.fake.switch(&key, false).unwrap();
    test.guard.update().unwrap();
    assert_eq!(test.device().status, Status::Blocked);
}

#[test]
fn a_device_that_keeps_reconnecting_is_ignored() {
    let mut test = Test::new();
    for _ in 0..MAX_CONNECTIONS + 20 {
        let key = test.plug(0, &[KEYBOARD]);
        test.unplug(&key);
    }
    let events = test.events();
    assert_eq!(events.iter().filter(|e| *e == "device_connected").count(), MAX_CONNECTIONS);
    assert_eq!(events.iter().filter(|e| *e == "device_reconnects_too_often").count(), 1);
    let key = test.plug(0, &[KEYBOARD]);
    assert_eq!(test.device().status, Status::Quarantined);
    assert!(!test.is_on(&key));
}

#[test]
fn stopping_switches_off_what_is_being_scanned() {
    let mut test = Test::new();
    let results = test.control_scans();
    let key = test.plug(0, &[DISK]);
    test.wait_for_scan(&key);
    test.guard.stop();
    assert!(!test.is_on(&key));
    assert_eq!(test.events().last().unwrap(), "daemon_stopped");
    results.send(scanned(Outcome::Clean)).unwrap();
}

#[test]
fn a_restart_leaves_a_trace_of_what_stays_on() {
    // The daemon was killed after it had switched a device on, but before the entry.
    let fake = Fake::default();
    let mut test = Test::stopped(fake.clone());
    fake.world().enforcing = true;
    let key = test.insert("1-1", true, descriptors_of(0, &[KEYBOARD]));
    fake.world().permissions.insert(key, Permission::Approved(Access::Full));
    test.guard.start().unwrap();
    assert_eq!(test.device().status, Status::Approved);
    assert!(test.events().contains(&"device_stays_on".to_owned()));
}

#[test]
fn a_hub_with_many_ports_cannot_flood_the_log() {
    let mut test = Test::new();
    for port in 0..500 {
        let raw = descriptors_of(0, &[KEYBOARD]);
        let key = test.insert(&format!("1-2.{}.{}", port % 4, port / 4), false, raw);
        test.guard.update().unwrap();
        test.unplug(&key);
    }
    let count = |name: &str| test.guard.audit_log(5000).iter().filter(|e| e.event == name).count();
    assert_eq!(count("device_connected"), MAX_CONNECTIONS_BEHIND);
    assert_eq!(count("device_reconnects_too_often"), 1);
    // Another port of the computer is not affected.
    test.plug(0, &[KEYBOARD]);
    assert_eq!(test.device().status, Status::Waiting);
}

#[test]
fn nobody_waits_for_a_disk_that_is_written_out() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    let id = test.settled().id;
    for block_too in [false, true] {
        test.guard.approve(&id, Access::ReadWrite, true, false, &person(1000)).unwrap();
        let (finish, wait) = channel();
        *test.fake.flush.lock().unwrap() = Some(wait);
        let (guard, ejected) = (Arc::clone(&test.guard), id.clone());
        let ejecting = thread::spawn(move || guard.eject(&ejected, &person(1000)));
        while test.device().status != Status::Busy {
            thread::sleep(Duration::from_millis(1));
        }
        // All of these answer at once, and nobody else can use the disk meanwhile.
        test.guard.update().unwrap();
        assert!(test.guard.status().enforcing);
        assert!(test.guard.eject(&id, &person(1000)).is_err());
        assert!(test.is_on(&key));
        if block_too {
            test.guard.block(&id, &person(1000)).unwrap();
            assert!(!test.is_on(&key));
        }
        finish.send(()).unwrap();
        assert_eq!(ejecting.join().unwrap().is_err(), block_too);
        let expected = if block_too { Status::Blocked } else { Status::Ejected };
        assert_eq!(test.device().status, expected);
        assert!(!test.is_on(&key));
        *test.fake.flush.lock().unwrap() = None;
    }
}

#[test]
fn a_disk_removed_while_it_is_written_out_is_gone() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    let id = test.settled().id;
    test.approve(Access::ReadWrite).unwrap();
    let (finish, wait) = channel();
    *test.fake.flush.lock().unwrap() = Some(wait);
    let guard = Arc::clone(&test.guard);
    let ejecting = thread::spawn(move || guard.eject(&id, &person(1000)));
    while test.device().status != Status::Busy {
        thread::sleep(Duration::from_millis(1));
    }
    test.unplug(&key);
    finish.send(()).unwrap();
    assert!(ejecting.join().unwrap().unwrap_err().contains("removed"));
    assert!(test.guard.devices().is_empty());
}

#[test]
fn a_device_that_does_not_go_off_is_tried_again() {
    // Whatever led there, the next update must not take it for a device that is off.
    let restore = |test: &Test, key: &Key, expected: Status| {
        test.guard.update().unwrap(); // fails as well
        assert!(test.is_on(key));
        test.fake.world().fail_switch_off = false;
        test.guard.update().unwrap();
        assert!(!test.is_on(key));
        assert_eq!(test.device().status, expected);
    };
    // A new device that is on.
    let mut test = Test::new();
    test.fake.world().fail_switch_off = true;
    let key = test.insert("1-1", true, descriptors_of(0, &[KEYBOARD]));
    test.guard.update().unwrap();
    restore(&test, &key, Status::Waiting);
    // One that a person blocks. They are told.
    test.approve(Access::Full).unwrap();
    test.fake.world().fail_switch_off = true;
    let error = test.guard.block(&test.device().id, &person(1000)).unwrap_err();
    assert!(error.contains("still on"));
    restore(&test, &key, Status::Blocked);
    // One whose approval cannot be recorded.
    let log = test.dir.path().join("audit.jsonl");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    test.fake.world().fail_switch_off = true;
    assert!(test.approve(Access::Full).unwrap_err().contains("audit log"));
    restore(&test, &key, Status::Waiting);
    // One that is unplugged. There is nothing to switch off, so it is just gone.
    test.fake.world().fail_switch_off = true;
    test.unplug(&key);
    assert!(test.guard.devices().is_empty());
}

#[test]
fn a_disk_that_does_not_go_off_is_not_called_ejected() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    let id = test.settled().id;
    test.approve(Access::ReadOnly).unwrap();
    test.fake.world().fail_switch_off = true;
    assert!(test.guard.eject(&id, &person(1000)).is_err());
    assert!(test.guard.rescan(&id, &person(1000)).is_err());
    let device = test.device();
    assert_eq!((device.status, device.access), (Status::Approved, Some(Access::ReadOnly)));
    assert!(test.is_on(&key));
}

#[test]
fn a_block_holds_although_the_scan_switches_the_disk_on() {
    for off_fails_at_the_end in [false, true] {
        let mut test = Test::new();
        let results = test.control_scans();
        let key = test.plug(0, &[DISK]);
        test.wait_for_scan(&key);
        test.guard.block(&test.device().id, &person(1000)).unwrap();
        // The scan had just been about to switch it on.
        test.fake.switch(&key, true).unwrap();
        test.fake.world().fail_switch_off = true;
        test.guard.update().unwrap();
        assert!(test.is_on(&key));
        test.guard.stop(); // reports the failure, and does not crash
        test.fake.world().fail_switch_off = off_fails_at_the_end;
        results.send(scanned(Outcome::Clean)).unwrap();
        assert_eq!(test.settled().status, Status::Blocked);
        test.fake.world().fail_switch_off = false;
        test.guard.update().unwrap();
        assert!(!test.is_on(&key));
    }
}

#[test]
fn a_device_that_vanishes_while_somebody_looks_is_added_later() {
    let fake = Fake::default();
    let mut test = Test::stopped(fake.clone());
    fake.world().vanishing = true;
    test.insert("1-1", true, descriptors_of(0, &[KEYBOARD]));
    test.guard.start().unwrap();
    test.guard.update().unwrap();
    assert!(test.guard.devices().is_empty());
    fake.world().vanishing = false;
    test.guard.update().unwrap();
    assert_eq!(test.device().status, Status::Waiting);
}

#[test]
fn a_changed_disk_that_vanishes_is_not_scanned() {
    let mut test = Test::new();
    let key = test.plug(0, &[DISK]);
    test.settled();
    test.approve(Access::ReadWrite).unwrap();
    test.fake.world().changed.insert(key.clone());
    test.fake.world().vanishing = true;
    test.guard.update().unwrap();
    assert!(!test.is_on(&key));
    assert!(!test.events().contains(&"disk_changed".to_owned()));
    test.unplug(&key);
    assert!(test.guard.devices().is_empty());
}

#[test]
fn what_makes_no_sense_is_refused() {
    let mut test = Test::new();
    let root = person(0);
    let key = test.plug(0, &[KEYBOARD]);
    let id = test.device().id;
    let refused = |answer: Answer<Device>, why: &str| {
        let error = answer.unwrap_err();
        assert!(error.contains(why), "{error}");
    };
    refused(test.guard.approve("nothing", Access::Full, true, false, &root), "no device");
    refused(test.approve(Access::ReadOnly), "not a disk");
    refused(test.guard.approve(&id, Access::Full, false, true, &person(1000)), "only root");
    refused(test.guard.eject(&id, &root), "not a disk");
    refused(test.guard.rescan(&id, &root), "not a disk");
    assert!(!test.is_on(&key));
    test.approve(Access::Full).unwrap();
    refused(test.approve(Access::Full), "on already");
    test.unplug(&key);

    let results = test.control_scans();
    let key = test.plug(0, &[DISK]);
    let id = test.device().id;
    refused(test.approve(Access::ReadOnly), "being scanned");
    refused(test.guard.eject(&id, &root), "being scanned");
    results.send(scanned(Outcome::Findings)).unwrap();
    test.settled();
    refused(test.approve(Access::Full), "for reading");
    refused(test.guard.eject(&id, &root), "off already");
    refused(test.guard.approve(&id, Access::ReadOnly, true, true, &root), "cannot be remembered");
    assert!(!test.is_on(&key));
}

#[test]
fn a_scan_that_fails_leads_to_quarantine() {
    let mut test = Test::new();
    let results = test.control_scans();
    test.plug(0, &[DISK]);
    results.send(Err(anyhow::anyhow!("the scanner died"))).unwrap();
    let device = test.settled();
    assert_eq!(device.status, Status::Quarantined);
    let scan = device.scan.unwrap();
    assert_eq!((scan.outcome, scan.error.as_str()), (Outcome::Failed, "the scanner died"));
}
