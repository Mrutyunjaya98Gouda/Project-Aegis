//! The audit log of the daemon. The format itself is in the crate `aegis-audit`.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_audit::json::{Json, object};
use aegis_audit::{Entry, Error, Hash, Keys, Log};
use aegis_common::protocol::AuditEntry;

pub const LOG_FILE: &str = "/var/log/aegis/audit.jsonl";
pub const KEY_DIRECTORY: &str = "/var/lib/aegis";
/// Entries kept in memory for the desktop app and the command line.
const RECENT: usize = 500;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub struct Audit {
    path: PathBuf,
    keys: PathBuf,
    max_bytes: u64,
    log: Option<Log>,
    recent: VecDeque<AuditEntry>,
    /// Shown in the status until the daemon is started again.
    pub warning: Option<String>,
}

fn for_display(entry: Entry) -> AuditEntry {
    AuditEntry {
        seq: entry.seq,
        time: entry.time_ns / 1_000_000_000,
        event: entry.event_type,
        actor: entry.actor,
        description: entry.description,
        // Both are JSON. The canonical form is the only thing they have in common.
        metadata: serde_json::from_str(&entry.metadata.to_canonical()).unwrap_or_default(),
    }
}

impl Audit {
    pub fn new(path: &Path, keys: &Path, max_bytes: u64) -> Self {
        Audit {
            path: path.to_owned(),
            keys: keys.to_owned(),
            max_bytes,
            log: None,
            recent: VecDeque::new(),
            warning: None,
        }
    }

    fn head_path(&self, log: &Path) -> PathBuf {
        let mut name = log.as_os_str().to_owned();
        name.push(".head");
        debug_assert!(log.starts_with(self.path.parent().unwrap_or(Path::new(""))));
        name.into()
    }

    /// Opens the log, or starts one. A log that fails its verification is kept under
    /// another name and is never continued: that would cover up the damage.
    pub fn open(&mut self) -> Result<(), Error> {
        self.log = None;
        // The first log is made right after the keys. If there are keys, there was a log.
        let had_keys = self.keys.join(aegis_audit::MAC_KEY_FILE).exists();
        let keys = Keys::load_or_create(&self.keys)?;
        if !self.path.exists() && !self.head_path(&self.path).exists() {
            if had_keys {
                let problem = "The audit log is missing, although there was one";
                tracing::error!("{problem}");
                self.warning = Some(format!("{problem}. A new one was started."));
                self.log = Some(Log::create(&self.path, keys)?);
                return self.record("audit_log_started", "aegis", problem, object([]));
            }
            self.log = Some(Log::create(&self.path, keys)?);
            return self.record(
                "audit_log_started",
                "aegis",
                "A new audit log was started",
                object([]),
            );
        }
        let mut recent = VecDeque::new();
        match Log::open(&self.path, keys, |entry| {
            if recent.len() == RECENT {
                recent.pop_front();
            }
            recent.push_back(for_display(entry));
        }) {
            Ok(log) => {
                let removed = log.removed_unconfirmed();
                self.log = Some(log);
                self.recent = recent;
                if removed {
                    self.record(
                        "audit_log_repaired",
                        "aegis",
                        "An entry whose writing was never finished was removed",
                        object([]),
                    )?;
                }
                Ok(())
            }
            Err(Error::Integrity(problems)) => {
                let problem = problems.join(" ");
                tracing::error!("the audit log failed its verification: {problem}");
                let kept = self.move_away()?;
                self.warning = Some(format!(
                    "The audit log failed its verification and was kept as {}. {problem}",
                    kept.display()
                ));
                self.start_after(
                    &kept,
                    "The previous audit log failed its verification",
                    vec![("problem", problem.into())],
                )
            }
            Err(e) => Err(e),
        }
    }

    fn move_away(&self) -> std::io::Result<PathBuf> {
        let kept = (0..)
            .map(|n| self.path.with_extension(format!("{}-{n}.jsonl", now())))
            .find(|path| !path.exists() && !self.head_path(path).exists())
            .expect("some number is free");
        // The head last. If this is interrupted, the log does not look like a new one.
        for (from, to) in
            [(self.path.clone(), kept.clone()), (self.head_path(&self.path), self.head_path(&kept))]
        {
            match fs::rename(from, to) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(kept)
    }

    /// Starts a new log whose first entry names the one before it.
    fn start_after(
        &mut self,
        previous: &Path,
        why: &str,
        more: Vec<(&str, Json)>,
    ) -> Result<(), Error> {
        self.log = Some(Log::create(&self.path, Keys::load(&self.keys)?)?);
        let mut metadata = object([("previous_file", previous.display().to_string().into())]);
        if let Json::Object(fields) = &mut metadata {
            fields.extend(more.into_iter().map(|(name, value)| (name.to_owned(), value)));
        }
        self.record("audit_log_started", "aegis", why, metadata)
    }

    /// Writes an entry to the disk. Nothing may happen that depends on it if this fails.
    pub fn record(
        &mut self,
        event: &str,
        actor: &str,
        description: &str,
        metadata: Json,
    ) -> Result<(), Error> {
        if self.log.is_none() {
            self.open()?;
        }
        if self.log.as_ref().is_some_and(|log| log.len_bytes() >= self.max_bytes) {
            self.rotate()?;
        }
        let log = self.log.as_mut().expect("it was opened above");
        match log.append(event, actor, description, metadata.clone()) {
            Ok(entry) => {
                self.show(entry);
                Ok(())
            }
            Err(Error::Integrity(_)) => {
                // Somebody changed it while the daemon was running. Look at all of it.
                self.open()?;
                let log = self.log.as_mut().expect("it was opened above");
                let entry = log.append(event, actor, description, metadata)?;
                self.show(entry);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn show(&mut self, entry: Entry) {
        if self.recent.len() >= RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(for_display(entry));
    }

    fn rotate(&mut self) -> Result<(), Error> {
        let Some(log) = self.log.take() else { return Ok(()) };
        let (size, root): (u64, Hash) = (log.head().size, log.head().root);
        let id = log.head().log_id.clone();
        drop(log);
        let kept = self.move_away()?;
        self.start_after(
            &kept,
            "The previous audit log was full",
            vec![
                ("previous_log_id", id.into()),
                ("previous_entries", size.into()),
                ("previous_root", hex::encode(root).into()),
            ],
        )
    }

    pub fn entries(&self) -> u64 {
        self.log.as_ref().map_or(0, |log| log.head().size)
    }

    /// The newest entries first.
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        self.recent.iter().rev().take(limit).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit(dir: &Path, max_bytes: u64) -> Audit {
        Audit::new(&dir.join("audit.jsonl"), dir, max_bytes)
    }

    fn logs(dir: &Path) -> Vec<PathBuf> {
        let mut logs: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        logs.sort();
        logs
    }

    fn is_valid(dir: &Path, log: &Path) -> bool {
        let keys = Keys::load(dir).unwrap();
        aegis_audit::verify(log, Some(&keys.mac), None).unwrap().is_valid()
    }

    #[test]
    fn a_changed_log_is_kept_and_named() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = audit(dir.path(), u64::MAX);
        first.open().unwrap();
        first.record("test", "me", "First", object([])).unwrap();
        // The newest entry is removed while nobody is looking.
        let path = dir.path().join("audit.jsonl");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.split_inclusive('\n').next().unwrap()).unwrap();
        let mut second = audit(dir.path(), u64::MAX);
        second.open().unwrap();
        assert!(second.warning.is_some());
        assert_eq!(second.recent(9)[0].event, "audit_log_started");
        let logs = logs(dir.path());
        assert_eq!(logs.len(), 2);
        assert_eq!(logs.iter().filter(|log| is_valid(dir.path(), log)).count(), 1);
    }

    #[test]
    fn a_change_while_running_is_noticed_at_the_next_entry() {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = audit(dir.path(), u64::MAX);
        audit.open().unwrap();
        audit.record("test", "me", "First", object([])).unwrap();
        fs::write(dir.path().join("audit.jsonl"), "").unwrap();
        audit.record("test", "me", "Second", object([])).unwrap();
        assert!(audit.warning.is_some());
        assert_eq!(audit.recent(1)[0].description, "Second");
        assert!(is_valid(dir.path(), &dir.path().join("audit.jsonl")));
    }

    #[test]
    fn a_deleted_log_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut first = audit(dir.path(), u64::MAX);
        first.open().unwrap();
        assert!(first.warning.is_none());
        let delete = || {
            fs::remove_file(&path).unwrap();
            fs::remove_file(first.head_path(&path)).unwrap();
        };
        delete();
        let mut second = audit(dir.path(), u64::MAX);
        second.open().unwrap();
        assert!(second.warning.as_ref().unwrap().contains("missing"));
        // Also while the daemon is running, and the event itself is not lost.
        second.warning = None;
        delete();
        second.record("test", "me", "Second", object([])).unwrap();
        assert!(second.warning.as_ref().unwrap().contains("missing"));
        assert_eq!(second.recent(1)[0].description, "Second");
    }

    #[test]
    fn an_entry_that_was_never_confirmed_leaves_a_trace() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = audit(dir.path(), u64::MAX);
        first.open().unwrap();
        let head_path = first.head_path(&first.path);
        let head = fs::read(&head_path).unwrap();
        first.record("lost", "me", "", object([])).unwrap();
        fs::write(&head_path, head).unwrap(); // as if the power was cut before the head
        let mut second = audit(dir.path(), u64::MAX);
        second.open().unwrap();
        let events: Vec<_> = second.recent(9).into_iter().map(|e| e.event).collect();
        assert_eq!(events, ["audit_log_repaired", "audit_log_started"]);
        assert!(second.warning.is_none());
        assert!(is_valid(dir.path(), &dir.path().join("audit.jsonl")));
    }

    #[test]
    fn a_full_log_is_followed_by_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = audit(dir.path(), 2000);
        audit.open().unwrap();
        for _ in 0..10 {
            audit.record("test", "me", "An event", object([])).unwrap();
        }
        assert!(audit.warning.is_none());
        let logs = logs(dir.path());
        assert!(logs.len() > 2, "{logs:?}");
        assert!(logs.iter().all(|log| is_valid(dir.path(), log)));
        assert_eq!(audit.recent(100).len(), 10 + logs.len());
    }

    #[test]
    fn a_log_that_cannot_be_written_is_an_error_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("logs");
        fs::write(&blocked, "").unwrap();
        let mut audit = Audit::new(&blocked.join("audit.jsonl"), dir.path(), u64::MAX);
        assert!(audit.open().is_err());
        assert!(audit.record("test", "me", "", object([])).is_err());
        fs::remove_file(&blocked).unwrap();
        fs::create_dir(&blocked).unwrap();
        audit.record("test", "me", "", object([])).unwrap();
        assert_eq!(audit.entries(), 2);
    }

    #[test]
    fn a_long_life_does_not_fill_the_memory() {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = audit(dir.path(), u64::MAX);
        audit.open().unwrap();
        for _ in 0..RECENT + 5 {
            audit.record("test", "me", "", object([])).unwrap();
        }
        assert_eq!(audit.recent.len(), RECENT);
        // Also after somebody changed the log, and after a restart.
        fs::write(dir.path().join("audit.jsonl"), "").unwrap();
        for _ in 0..5 {
            audit.record("test", "me", "", object([])).unwrap();
        }
        assert_eq!(audit.recent.len(), RECENT);
        let mut long = self::audit(dir.path(), u64::MAX);
        for _ in 0..RECENT + 5 {
            long.record("test", "me", "", object([])).unwrap();
        }
        let mut again = self::audit(dir.path(), u64::MAX);
        again.open().unwrap();
        assert_eq!(again.recent.len(), RECENT);
    }

    #[test]
    fn a_lost_half_of_the_log_is_not_a_new_start() {
        for lost in ["audit.jsonl", "audit.jsonl.head"] {
            let dir = tempfile::tempdir().unwrap();
            audit(dir.path(), u64::MAX).open().unwrap();
            fs::remove_file(dir.path().join(lost)).unwrap();
            let mut second = audit(dir.path(), u64::MAX);
            second.open().unwrap();
            assert!(second.warning.unwrap().contains("missing"), "{lost}");
        }
    }

    #[test]
    fn a_failed_log_that_cannot_be_kept_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = audit(dir.path(), u64::MAX);
        first.open().unwrap();
        // A log that is a directory can be neither read nor taken for a missing one.
        let path = dir.path().join("audit.jsonl");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(audit(dir.path(), u64::MAX).open().is_err());
        assert!(first.record("test", "me", "", object([])).is_err());
        assert!(path.is_dir());
    }
}
