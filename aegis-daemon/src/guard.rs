//! Decides what happens to each device.
//!
//! The rules, in short:
//! - A device is off unless this module has switched it on.
//! - Only a person's decision switches it on, now or remembered from before. Hubs are the
//!   exception, because the devices behind them are still off.
//! - If anything goes wrong on the way, the device stays off.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use aegis_audit::json::{Json, object};
use aegis_common::config::Policy;
use aegis_common::descriptors::{self, Descriptors, Kind, labels};
use aegis_common::device::{Access, Device, Outcome, ScanReport, Status};
use aegis_common::protocol::{AuditEntry, DaemonStatus, Remembered};

use crate::audit::{Audit, now};
use crate::grant::Permission;
use crate::linux::{Description, Evidence, System};
use crate::remembered::{self, Store};
use crate::usb::Key;

/// More connections than this in one port within a minute are not answered with a scan.
const MAX_CONNECTIONS: usize = 10;
/// The same for one port of the computer and everything behind it. A hub can claim to have
/// thousands of ports, so the limit for one of them is not enough.
const MAX_CONNECTIONS_BEHIND: usize = 60;
const CONNECTION_WINDOW: Duration = Duration::from_secs(60);

/// Who asks for something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub uid: u32,
    pub name: String,
}

impl std::fmt::Display for Person {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (uid {})", self.name, self.uid)
    }
}

const AEGIS: &str = "aegis";

struct Session {
    device: Device,
    description: Description,
    /// Missing if they cannot be understood.
    descriptors: Option<Descriptors>,
    evidence: Option<Evidence>,
    /// Somebody blocked the device while it was busy.
    block_requested: bool,
    /// Somebody is switching it off right now, outside of the lock.
    switching_off: bool,
    /// It reconnects so often that its events are left out of the audit log.
    quiet: bool,
}

struct State {
    sessions: BTreeMap<Key, Session>,
    audit: Audit,
    remembered: Store,
    connections: HashMap<String, Vec<Instant>>,
    enforcing: bool,
}

pub struct Guard {
    system: Box<dyn System>,
    policy: Policy,
    rules: usize,
    started: Instant,
    state: Mutex<State>,
}

type Answer<T> = Result<T, String>;

fn new_id() -> String {
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes).expect("the kernel has random numbers");
    hex::encode(bytes)
}

fn about(device: &Device) -> Json {
    object([
        ("device", device.id.as_str().into()),
        ("port", device.port.as_str().into()),
        ("usb_id", format!("{:04x}:{:04x}", device.vendor_id, device.product_id).into()),
        ("manufacturer", device.manufacturer.as_str().into()),
        ("product", device.product.as_str().into()),
        ("serial", device.serial.as_str().into()),
        ("functions", labels(&device.interfaces).into()),
    ])
}

fn with(mut metadata: Json, name: &str, value: impl Into<Json>) -> Json {
    if let Json::Object(fields) = &mut metadata {
        fields.insert(name.to_owned(), value.into());
    }
    metadata
}

fn describe_scan(metadata: Json, report: &ScanReport) -> Json {
    let outcome = match report.outcome {
        Outcome::Clean => "clean",
        Outcome::Partial => "partial",
        Outcome::Findings => "findings",
        Outcome::Failed => "failed",
    };
    let findings: Vec<Json> = report
        .findings
        .iter()
        .map(|f| object([("rule", f.rule.as_str().into()), ("offset", f.offset.into())]))
        .collect();
    let metadata = with(metadata, "outcome", outcome);
    let metadata = with(metadata, "bytes_read", report.bytes_read);
    let metadata = with(metadata, "bytes_total", report.bytes_total);
    let metadata = with(metadata, "findings", Json::List(findings));
    with(metadata, "error", report.error.as_str())
}

fn failed_scan(error: String) -> ScanReport {
    ScanReport {
        outcome: Outcome::Failed,
        bytes_total: 0,
        bytes_read: 0,
        findings: Vec::new(),
        error,
    }
}

fn access_name(access: Access) -> &'static str {
    match access {
        Access::ReadOnly => "read-only",
        Access::ReadWrite => "read-write",
        Access::Full => "full",
    }
}

impl Session {
    fn new(key: &Key, description: Description) -> Self {
        let parsed = descriptors::parse(&description.raw_descriptors);
        // Even if the rest makes no sense, show the numbers that identify the device.
        let raw_number = |at: usize| match description.raw_descriptors.get(at..at + 2) {
            Some(bytes) => u16::from_le_bytes([bytes[0], bytes[1]]),
            None => 0,
        };
        let device = Device {
            id: new_id(),
            port: key.port.clone(),
            devnum: key.devnum,
            vendor_id: raw_number(8),
            product_id: raw_number(10),
            manufacturer: description.manufacturer.clone(),
            product: description.product.clone(),
            serial: description.serial.clone(),
            kind: parsed.as_ref().map_or(Kind::Malformed, Descriptors::kind),
            interfaces: parsed.as_ref().map(|d| d.interfaces.clone()).unwrap_or_default(),
            status: Status::Waiting,
            access: None,
            reason: String::new(),
            scan: None,
            connected_at: now(),
        };
        Session {
            device,
            description,
            descriptors: parsed.ok(),
            evidence: None,
            block_requested: false,
            switching_off: false,
            quiet: false,
        }
    }

    /// Why nobody should approve this device by accident.
    fn risk(&self) -> Option<String> {
        match self.device.kind {
            Kind::Malformed => Some("its descriptors are not valid".into()),
            Kind::Disguised => Some(format!(
                "it is a disk and something else: {}",
                labels(&self.device.interfaces).join(", ")
            )),
            Kind::Hub | Kind::Other => None,
            Kind::Storage => match &self.device.scan {
                None => Some("it was not scanned".into()),
                Some(scan) => match scan.outcome {
                    Outcome::Clean | Outcome::Partial => None,
                    Outcome::Failed => Some(format!("it could not be scanned: {}", scan.error)),
                    Outcome::Findings => {
                        let rules: Vec<_> = scan.findings.iter().map(|f| f.rule.as_str()).collect();
                        Some(format!("the scan found {}", rules.join(", ")))
                    }
                },
            },
        }
    }

    fn set(&mut self, status: Status, reason: impl Into<String>) {
        self.device.status = status;
        self.device.reason = reason.into();
        self.device.access = None;
    }

    /// Off, and waiting for a decision. In quarantine if there is a risk.
    fn hold(&mut self) {
        match self.risk() {
            Some(risk) => self.set(Status::Quarantined, risk),
            None => self.set(Status::Waiting, ""),
        }
    }
}

impl State {
    /// Records something that has happened already. A failure is only reported, because
    /// there is nothing left to stop.
    fn note(&mut self, event: &str, actor: &str, description: &str, metadata: Json) {
        tracing::info!(event, actor, metadata = metadata.to_canonical(), "{description}");
        if let Err(e) = self.audit.record(event, actor, description, metadata) {
            tracing::error!("{e}");
            self.audit.warning = Some(format!("Events are missing in the audit log. {e}"));
        }
    }

    /// Counts a connection. Returns whether there were too many within the last minute, and
    /// whether this is the first one of those.
    fn count_connection(&mut self, port: &str) -> (bool, bool) {
        self.connections.retain(|_, times| {
            times.retain(|time| time.elapsed() < CONNECTION_WINDOW);
            !times.is_empty()
        });
        let behind = format!("behind {}", port.split('.').next().unwrap_or(port));
        let (mut too_many, mut first) = (false, false);
        for (name, limit) in [(port, MAX_CONNECTIONS), (&behind, MAX_CONNECTIONS_BEHIND)] {
            let times = self.connections.entry(name.to_owned()).or_default();
            times.push(Instant::now());
            too_many |= times.len() > limit;
            first |= times.len() == limit + 1;
        }
        (too_many, first)
    }

    /// Finds a device again after the lock was free for a while.
    fn session(&mut self, key: &Key, id: &str) -> Answer<&mut Session> {
        self.sessions
            .get_mut(key)
            .filter(|session| session.device.id == id)
            .ok_or_else(|| "the device was removed in the meantime".into())
    }

    fn find(&self, id: &str) -> Answer<Key> {
        self.sessions
            .iter()
            .find(|(_, session)| session.device.id == id)
            .map(|(key, _)| key.clone())
            .ok_or_else(|| format!("there is no device {id}. It may have been removed"))
    }
}

/// A device that nobody else may touch until the work on it is done.
struct Work {
    key: Key,
    id: String,
    description: Description,
    descriptors: Option<Descriptors>,
    evidence: Option<Evidence>,
    /// What the device was before.
    before: (Status, String, Option<Access>),
}

impl Guard {
    pub fn new(
        system: Box<dyn System>,
        policy: Policy,
        rules: usize,
        audit: Audit,
        remembered: Store,
    ) -> Arc<Self> {
        Arc::new(Guard {
            system,
            policy,
            rules,
            started: Instant::now(),
            state: Mutex::new(State {
                sessions: BTreeMap::new(),
                audit,
                remembered,
                connections: HashMap::new(),
                enforcing: false,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes over the devices that are connected. Call this once, after new devices are
    /// already refused.
    pub fn start(self: &Arc<Self>) -> std::io::Result<()> {
        let is_restart = self.system.is_enforcing();
        self.system.deny_new_devices()?;
        let mut state = self.state();
        state.enforcing = true;
        let rules = self.rules as u64;
        let metadata = object([
            ("version", env!("CARGO_PKG_VERSION").into()),
            ("rules", rules.into()),
            ("restarted", is_restart.into()),
        ]);
        state.note("daemon_started", AEGIS, "Aegis was started", metadata);
        for (key, is_on) in self.system.devices()? {
            // Whatever is on although the state from before a restart does not mention it
            // was being checked when the daemon ended. It is treated as new.
            let permission = match self.system.permission(&key) {
                None if is_on && !is_restart => {
                    self.system.trust(&key)?;
                    Some(Permission::Trusted)
                }
                permission => permission.filter(|_| is_on),
            };
            match permission {
                Some(permission) => self.keep(&mut state, key, permission),
                None => self.add(&mut state, key, is_on),
            }
        }
        // Last. If the daemon ends before this, the next start begins from scratch.
        self.system.set_enforcing()
    }

    fn keep(&self, state: &mut State, key: Key, permission: Permission) {
        let Ok(description) = self.system.describe(&key) else { return };
        let mut session = Session::new(&key, description);
        match permission {
            Permission::Trusted => {
                session.set(Status::Trusted, "connected before Aegis was started");
                state.note(
                    "device_trusted",
                    AEGIS,
                    "A device was connected before Aegis was started, so it was not checked",
                    about(&session.device),
                );
            }
            Permission::Approved(access) => {
                session.set(Status::Approved, "approved before Aegis was restarted");
                session.device.access = Some(access);
                // The daemon may have ended right after it had switched the device on, and
                // before it could record that.
                let metadata = with(about(&session.device), "access", access_name(access));
                state.note(
                    "device_stays_on",
                    AEGIS,
                    "A device that was approved before Aegis was restarted stays on",
                    metadata,
                );
            }
        }
        state.sessions.insert(key, session);
    }

    /// Compares what is connected with what is known, and deals with the difference.
    /// Works no matter which events were missed.
    pub fn update(self: &Arc<Self>) -> std::io::Result<()> {
        let denied_again = self.system.deny_new_devices();
        let mut state = self.state();
        state.enforcing = denied_again.is_ok();
        if denied_again? {
            state.note(
                "protection_restored",
                AEGIS,
                "Something had allowed new devices. They are refused again",
                object([]),
            );
        }
        let connected: BTreeMap<Key, bool> = self.system.devices()?.into_iter().collect();
        let removed: Vec<Key> =
            state.sessions.keys().filter(|key| !connected.contains_key(key)).cloned().collect();
        for key in removed {
            self.remove(&mut state, &key);
        }
        for (key, is_on) in connected {
            if state.sessions.contains_key(&key) {
                self.check(&mut state, &key, is_on);
            } else {
                self.add(&mut state, key, is_on);
            }
        }
        Ok(())
    }

    fn remove(&self, state: &mut State, key: &Key) {
        // The device is gone. This only deletes the grant.
        if let Err(e) = self.system.switch_off(key) {
            tracing::warn!(port = key.port, "cannot delete the state of a removed device: {e}");
        }
        let Some(session) = state.sessions.remove(key) else { return };
        if !session.quiet {
            let was_busy = session.device.status == Status::Busy;
            let metadata = with(about(&session.device), "while_busy", was_busy);
            state.note("device_removed", AEGIS, "A device was removed", metadata);
        }
    }

    fn add(self: &Arc<Self>, state: &mut State, key: Key, is_on: bool) {
        if is_on && let Err(e) = self.system.switch_off(&key) {
            tracing::error!(
                port = key.port,
                "cannot switch off a device that was not approved: {e}"
            );
        }
        // It was removed again already. If not, the next update tries once more.
        let Ok(description) = self.system.describe(&key) else { return };
        let mut session = Session::new(&key, description);
        let (too_many, first) = state.count_connection(&key.port);
        if too_many {
            session.quiet = true;
            session.set(Status::Quarantined, "it reconnects too often");
            if first {
                state.note(
                    "device_reconnects_too_often",
                    AEGIS,
                    "Further connections in this port are neither scanned nor recorded",
                    about(&session.device),
                );
            }
            state.sessions.insert(key, session);
            return;
        }
        state.note("device_connected", AEGIS, "A new device was connected", about(&session.device));
        session.hold();
        let kind = session.device.kind;
        let remembered = state.remembered.access(&remembered::key(&key.port, &session.description));
        let risk = session.risk();
        state.sessions.insert(key.clone(), session);
        match kind {
            Kind::Storage => self.start_scan(state, &key),
            Kind::Hub if self.policy.allow_hubs => {
                self.start_approval(state, &key, Access::Full, AEGIS);
            }
            Kind::Hub | Kind::Other => {
                if let Some(access) = remembered {
                    self.start_approval(state, &key, access, AEGIS);
                }
            }
            Kind::Disguised | Kind::Malformed => {
                let session = &state.sessions[&key];
                let metadata = with(about(&session.device), "reason", risk.unwrap_or_default());
                state.note("device_quarantined", AEGIS, "A device looks suspicious", metadata);
            }
        }
    }

    /// Looks for changes of a known device that did not come from here.
    fn check(self: &Arc<Self>, state: &mut State, key: &Key, is_on: bool) {
        let Some(session) = state.sessions.get_mut(key) else { return };
        let device = &session.device;
        match device.status {
            // It was blocked just before the work on it switched it on.
            Status::Busy if is_on && session.block_requested && !session.switching_off => {
                if let Err(e) = self.system.switch_off(key) {
                    tracing::error!(port = key.port, "cannot switch a blocked device off: {e}");
                }
            }
            Status::Busy | Status::Trusted => {}
            Status::Approved if !is_on => {
                session.set(Status::Blocked, "something else switched it off");
                let metadata = about(&session.device);
                let _ = self.system.switch_off(key);
                state.note(
                    "device_switched_off",
                    "unknown",
                    "Something else switched a device off",
                    metadata,
                );
            }
            Status::Approved => {
                let is_disk = matches!(device.access, Some(Access::ReadOnly | Access::ReadWrite));
                if is_disk && !self.system.is_unchanged(key).unwrap_or(false) {
                    let metadata = about(device);
                    if let Err(e) = self.system.switch_off(key) {
                        tracing::error!(port = key.port, "cannot switch a changed disk off: {e}");
                    }
                    // Unplugged between two looks. The next update sees that.
                    if self.system.describe(key).is_err() {
                        return;
                    }
                    state.note(
                        "disk_changed",
                        AEGIS,
                        "An approved device has another disk or card now, so it is scanned again",
                        metadata,
                    );
                    self.start_scan(state, key);
                }
            }
            _ if is_on => {
                let metadata = about(device);
                if let Err(e) = self.system.switch_off(key) {
                    tracing::error!(port = key.port, "cannot switch a device off: {e}");
                }
                state.note(
                    "device_switched_off_again",
                    AEGIS,
                    "Something else had switched on a device that is not approved",
                    metadata,
                );
            }
            _ => {}
        }
    }

    /// Reserves a device for work outside of the lock.
    fn begin(state: &mut State, key: &Key, reason: &str) -> Work {
        let session = state.sessions.get_mut(key).expect("the caller found it");
        let device = &session.device;
        let before = (device.status, device.reason.clone(), device.access);
        session.set(Status::Busy, reason);
        session.block_requested = false;
        Work {
            key: key.clone(),
            id: session.device.id.clone(),
            description: session.description.clone(),
            descriptors: session.descriptors.clone(),
            evidence: session.evidence.clone(),
            before,
        }
    }

    /// Finds the session again after the work. It is gone if the device was removed. If a
    /// person blocked it in the meantime, that wins over the result.
    fn end<'a>(&self, state: &'a mut State, work: &Work) -> Option<&'a mut Session> {
        let session = state.sessions.get_mut(&work.key).filter(|s| s.device.id == work.id)?;
        if session.block_requested {
            if let Err(e) = self.system.switch_off(&work.key) {
                tracing::error!(port = work.key.port, "cannot switch a blocked device off: {e}");
            }
            session.set(Status::Blocked, "");
            return None;
        }
        Some(session)
    }

    fn start_scan(self: &Arc<Self>, state: &mut State, key: &Key) {
        if let Some(session) = state.sessions.get_mut(key) {
            (session.device.scan, session.evidence) = (None, None);
        }
        let work = Self::begin(state, key, "being scanned");
        let guard = Arc::clone(self);
        thread::spawn(move || guard.scan(&work));
    }

    fn scan(self: &Arc<Self>, work: &Work) {
        let result = match &work.descriptors {
            Some(descriptors) => self.system.scan(&work.key, descriptors),
            None => Err(anyhow::anyhow!("its descriptors are not valid")),
        };
        let (report, evidence) = match result {
            Ok((report, evidence)) => (report, Some(evidence)),
            Err(e) => (failed_scan(format!("{e:#}")), None),
        };
        let mut state = self.state();
        let Some(session) = self.end(&mut state, work) else { return };
        session.evidence = evidence;
        session.device.scan = Some(report.clone());
        session.hold();
        let is_waiting = session.device.status == Status::Waiting;
        let metadata = describe_scan(about(&session.device), &report);
        state.note("scan_finished", AEGIS, "A device was scanned", metadata);
        let remembered =
            state.remembered.access(&remembered::key(&work.key.port, &work.description));
        if let Some(access) = remembered.filter(|_| is_waiting) {
            self.start_approval(&mut state, &work.key, access, AEGIS);
        }
    }

    /// Approves a device without waiting for the result.
    fn start_approval(self: &Arc<Self>, state: &mut State, key: &Key, access: Access, actor: &str) {
        let work = Self::begin(state, key, "being switched on");
        let (guard, actor) = (Arc::clone(self), actor.to_owned());
        thread::spawn(move || {
            if let Err(e) = guard.finish_approval(&work, access, &actor) {
                tracing::warn!(port = work.key.port, "a device was not switched on: {e}");
            }
        });
    }

    fn finish_approval(&self, work: &Work, access: Access, actor: &str) -> Answer<Device> {
        let (key, description) = (&work.key, &work.description);
        let is_hub = work.descriptors.as_ref().is_some_and(|d| d.kind() == Kind::Hub);
        let result = match (access, &work.descriptors) {
            (Access::Full, _) if is_hub => self.system.switch_on_hub(key),
            (Access::Full, _) => self.system.switch_on(key, description),
            (_, Some(descriptors)) => self.system.switch_on_disk(
                key,
                description,
                descriptors,
                access,
                work.evidence.as_ref(),
            ),
            (_, None) => Err(anyhow::anyhow!("its descriptors are not valid")),
        };
        let mut state = self.state();
        let Some(session) = self.end(&mut state, work) else {
            return Err("the device was removed or blocked in the meantime".into());
        };
        if let Err(e) = result {
            let error = format!("it could not be switched on: {e:#}");
            session.evidence = None;
            if session.device.kind == Kind::Storage {
                session.device.scan = Some(failed_scan(error.clone()));
            }
            session.set(Status::Quarantined, error.clone());
            let metadata = with(about(&session.device), "reason", error.as_str());
            state.note(
                "approval_failed",
                actor,
                "An approved device was not switched on",
                metadata,
            );
            return Err(error);
        }
        session.set(Status::Approved, "");
        session.device.access = Some(access);
        let device = session.device.clone();
        let event = if is_hub { "hub_switched_on" } else { "device_approved" };
        let text = if is_hub { "A hub was switched on" } else { "A device was approved" };
        let metadata = with(about(&device), "access", access_name(access));
        tracing::info!(event, actor, port = key.port, "{text}");
        // Nothing may be switched on without a trace.
        if let Err(e) = state.audit.record(event, actor, text, metadata) {
            tracing::error!("{e}");
            if let Err(e) = self.system.switch_off(key) {
                tracing::error!(port = key.port, "cannot switch a device off: {e}");
            }
            let reason = "the approval could not be written to the audit log";
            if let Some(session) = state.sessions.get_mut(key) {
                session.hold();
                session.device.reason = reason.into();
            }
            state.audit.warning = Some(format!("Approvals are refused. {e}"));
            return Err(reason.into());
        }
        Ok(device)
    }

    // What people can ask for

    pub fn approve(
        &self,
        id: &str,
        access: Access,
        accept_risk: bool,
        remember: bool,
        person: &Person,
    ) -> Answer<Device> {
        let mut state = self.state();
        let key = state.find(id)?;
        let session = &state.sessions[&key];
        match session.device.status {
            Status::Waiting | Status::Quarantined | Status::Blocked | Status::Ejected => {}
            Status::Busy => return Err(format!("the device is {}", session.device.reason)),
            Status::Approved | Status::Trusted => return Err("the device is on already".into()),
        }
        let is_disk = session.device.kind == Kind::Storage;
        if is_disk != (access != Access::Full) {
            return Err(if is_disk {
                "a disk is approved for reading, or for reading and writing".into()
            } else {
                "this device is not a disk, so it can only be approved as a whole".into()
            });
        }
        if let Some(risk) = session.risk() {
            if !accept_risk {
                return Err(format!("the device is in quarantine, because {risk}"));
            }
            if remember {
                return Err("a device in quarantine cannot be remembered".into());
            }
        }
        if remember && person.uid != 0 {
            return Err("only root may have a device remembered".into());
        }
        let work = Self::begin(&mut state, &key, "being switched on");
        drop(state);
        let device = self.finish_approval(&work, access, &person.to_string())?;
        if remember {
            let mut state = self.state();
            let stored = remembered::key(&work.key.port, &work.description);
            state
                .remembered
                .add(stored.clone(), &device, access)
                .map_err(|e| format!("the device is on, but cannot be remembered: {e}"))?;
            let metadata = with(about(&device), "key", stored);
            state.note(
                "device_remembered",
                &person.to_string(),
                "A device will be approved again",
                metadata,
            );
        }
        Ok(device)
    }

    pub fn block(&self, id: &str, person: &Person) -> Answer<Device> {
        let mut state = self.state();
        let key = state.find(id)?;
        let session = state.sessions.get_mut(&key).expect("it was just found");
        let was_busy = session.device.status == Status::Busy;
        // If there is work on it, that fails once it is off, but may be about to switch it on.
        session.block_requested = true;
        if !was_busy {
            session.set(Status::Busy, "being switched off");
        }
        session.switching_off = true;
        drop(state);
        let result = self.system.switch_off(&key);
        let mut state = self.state();
        let session = state.session(&key, id)?;
        session.switching_off = false;
        if !was_busy {
            session.set(Status::Blocked, "");
        }
        let device = session.device.clone();
        // The next update tries again.
        result.map_err(|e| format!("the device could not be switched off: {e}"))?;
        state.note("device_blocked", &person.to_string(), "A device was blocked", about(&device));
        Ok(device)
    }

    /// Switches a disk off that is on, after it was written out. That can take minutes, so
    /// nobody else may have to wait for it. The caller gets the lock back, and must say what
    /// the disk is now.
    fn take_out<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        key: &Key,
    ) -> Answer<MutexGuard<'a, State>> {
        let work = Self::begin(&mut state, key, "being written out and switched off");
        let session = state.sessions.get_mut(key).expect("begin found it");
        session.switching_off = true;
        drop(state);
        let result = self
            .system
            .prepare_eject(key)
            .map_err(|e| format!("{e:#}"))
            .and_then(|()| self.system.switch_off(key).map_err(|e| e.to_string()));
        let mut state = self.state();
        state.session(key, &work.id)?.switching_off = false;
        let Some(session) = self.end(&mut state, &work) else {
            return Err("the disk was blocked in the meantime".into());
        };
        // It stays as it was if somebody uses it. The next update notices if it is off.
        (session.device.status, session.device.reason, session.device.access) = work.before;
        result.map(|()| state)
    }

    /// Finds a disk that is on, or off, but not in the middle of something.
    fn find_disk(state: &State, id: &str) -> Answer<Key> {
        let key = state.find(id)?;
        let device = &state.sessions[&key].device;
        if device.kind != Kind::Storage {
            return Err("this device is not a disk".into());
        }
        if device.status == Status::Busy {
            return Err(format!("the device is {}", device.reason));
        }
        Ok(key)
    }

    pub fn eject(&self, id: &str, person: &Person) -> Answer<Device> {
        let mut state = self.state();
        let key = Self::find_disk(&state, id)?;
        if !matches!(state.sessions[&key].device.status, Status::Approved | Status::Trusted) {
            return Err("the disk is off already".into());
        }
        state = self.take_out(state, &key)?;
        let session = state.session(&key, id)?;
        session.set(Status::Ejected, "it can be unplugged");
        let device = session.device.clone();
        state.note("device_ejected", &person.to_string(), "A disk was ejected", about(&device));
        Ok(device)
    }

    pub fn rescan(self: &Arc<Self>, id: &str, person: &Person) -> Answer<Device> {
        let mut state = self.state();
        let key = Self::find_disk(&state, id)?;
        if matches!(state.sessions[&key].device.status, Status::Approved | Status::Trusted) {
            state = self.take_out(state, &key)?;
        }
        let metadata = about(&state.session(&key, id)?.device);
        state.note("scan_requested", &person.to_string(), "A person asked for a scan", metadata);
        self.start_scan(&mut state, &key);
        Ok(state.sessions[&key].device.clone())
    }

    pub fn forget(&self, key: &str, person: &Person) -> Answer<()> {
        if person.uid != 0 {
            return Err("only root may change which devices are remembered".into());
        }
        let mut state = self.state();
        if !state.remembered.remove(key).map_err(|e| e.to_string())? {
            return Err(format!("no remembered device has the key {key}"));
        }
        let metadata = object([("key", key.into())]);
        state.note(
            "device_forgotten",
            &person.to_string(),
            "A device is not remembered any more",
            metadata,
        );
        Ok(())
    }

    pub fn devices(&self) -> Vec<Device> {
        self.state().sessions.values().map(|session| session.device.clone()).collect()
    }

    pub fn remembered(&self) -> Vec<Remembered> {
        self.state().remembered.all().to_vec()
    }

    pub fn audit_log(&self, limit: usize) -> Vec<AuditEntry> {
        self.state().audit.recent(limit)
    }

    pub fn status(&self) -> DaemonStatus {
        let state = self.state();
        DaemonStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_secs: self.started.elapsed().as_secs(),
            enforcing: state.enforcing,
            rules: self.rules,
            audit_entries: state.audit.entries(),
            warnings: state.audit.warning.iter().cloned().collect(),
        }
    }

    /// Switches off what is in the middle of a scan. Everything else stays as it is, and
    /// new devices stay off.
    pub fn stop(&self) {
        let mut state = self.state();
        let busy: Vec<Key> = state
            .sessions
            .iter()
            .filter(|(_, session)| session.device.status == Status::Busy && !session.switching_off)
            .map(|(key, _)| key.clone())
            .collect();
        for key in busy {
            if let Err(e) = self.system.switch_off(&key) {
                tracing::error!(port = key.port, "cannot switch a device off: {e}");
            }
        }
        state.note("daemon_stopped", AEGIS, "Aegis was stopped. New devices stay off", object([]));
    }
}

#[cfg(test)]
mod tests;
