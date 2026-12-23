use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use nix::fcntl::{Flock, FlockArg};

use crate::json::Json;
use crate::keys::{Keys, write_atomically};
use crate::merkle::RootBuilder;
use crate::record::{Entry, Hash, Head, MAX_LINE_BYTES, genesis_hash};

#[derive(Debug)]
pub enum Error {
    /// The log on disk is not what was written.
    Integrity(Vec<String>),
    /// The entry cannot be stored in this format.
    Unsupported(&'static str),
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Integrity(problems) => {
                write!(f, "the audit log was changed: {}", problems.join(" "))
            }
            Error::Unsupported(what) => f.write_str(what),
            Error::Io(e) => write!(f, "the audit log cannot be used: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn lock(path: &Path, how: FlockArg) -> io::Result<Flock<File>> {
    let writable = how != FlockArg::LockShared;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .mode(0o600)
        .open(beside(path, ".lock"))?;
    Flock::lock(file, how).map_err(|(_, e)| e.into())
}

fn now_ns() -> u64 {
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since_1970.as_nanos()).unwrap_or(i64::MAX as u64)
}

fn new_uuid() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)?;
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let h = hex::encode(b);
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// What a verification found.
#[derive(Debug, Default)]
pub struct Verification {
    /// Entries that were read.
    pub size: u64,
    /// Empty if the log is intact.
    pub problems: Vec<String>,
    /// Things worth knowing that are not signs of tampering.
    pub notes: Vec<String>,
}

impl Verification {
    pub fn is_valid(&self) -> bool {
        self.problems.is_empty()
    }
}

/// The state after reading a log to its end.
struct Reading {
    tree: RootBuilder,
    last_hash: Hash,
    /// Where the last complete entry ends.
    end: u64,
    /// A whole entry follows that the head does not count.
    unconfirmed: bool,
    problems: Vec<String>,
    notes: Vec<String>,
}

const INTERRUPTED: &str = "The last line is an interrupted write, which was never confirmed.";

/// Event types that the format uses itself, to connect the files of a rotated log. Aegis
/// only knows single files, and must not take one of several for the whole log.
const RESERVED: &str = "tamperlog.";

/// Reads `length` bytes of the log and compares them with the head.
fn read_log(
    file: &File,
    length: u64,
    head: &Head,
    key: Option<&[u8; 32]>,
    mut on_entry: impl FnMut(Entry),
) -> io::Result<Reading> {
    let mut r = Reading {
        tree: RootBuilder::default(),
        last_hash: genesis_hash(&head.log_id),
        end: 0,
        unconfirmed: false,
        problems: Vec::new(),
        notes: Vec::new(),
    };
    let mut root_at_head = (head.size == 0).then(|| r.tree.root());
    let mut input = BufReader::new(file.take(length));
    let mut line = Vec::new();
    loop {
        line.clear();
        input.by_ref().take(MAX_LINE_BYTES as u64 + 1).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            break;
        }
        let seq = r.tree.size();
        let is_last = r.end + line.len() as u64 == length;
        let entry = Entry::from_line(&line);
        if seq >= head.size {
            // The head is signed and does not count this. A correct `mac` changes nothing:
            // it only proves that somebody with the MAC key wrote it.
            if !is_last {
                r.problems.push(format!(
                    "Several entries from {seq} on are not covered by the signed head. A crash \
                     leaves one at most."
                ));
            } else if entry.is_ok() {
                r.unconfirmed = true;
            } else {
                r.notes.push(INTERRUPTED.into());
            }
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                r.problems.push(format!("Entry {seq} is damaged: {e}. The rest was not checked."));
                break;
            }
        };
        if entry.event_type.starts_with(RESERVED) {
            r.problems.push(format!(
                "Entry {seq} belongs to a log with several files, which Aegis does not write."
            ));
        }
        if entry.seq != seq || entry.prev_hash != r.last_hash {
            r.problems.push(format!("Entry {seq} does not follow the one before it."));
        }
        let hash = entry.computed_hash();
        if entry.entry_hash != hash || key.is_some_and(|key| !entry.mac_is_valid(key)) {
            r.problems.push(format!("Entry {seq} was changed."));
        }
        r.last_hash = entry.entry_hash;
        r.tree.add(&hash);
        r.end += line.len() as u64;
        if r.tree.size() == head.size {
            root_at_head = Some(r.tree.root());
        }
        on_entry(entry);
        // One damaged entry can make every later one wrong. Ten say enough.
        if r.problems.len() >= 10 {
            break;
        }
    }
    match root_at_head {
        None if r.problems.is_empty() => r.problems.push(format!(
            "The log has {} entries but its head records {}. Entries were removed from the end.",
            r.tree.size(),
            head.size
        )),
        Some(root) if root != head.root => {
            r.problems.push("The entries do not match the head.".into());
        }
        _ => {}
    }
    Ok(r)
}

/// Checks a log without changing it.
///
/// `key` proves every entry and the head. `public_key` proves the head's signature, which
/// commits to all entries, so an auditor needs no secret.
pub fn verify(
    path: &Path,
    key: Option<&[u8; 32]>,
    public_key: Option<&VerifyingKey>,
) -> io::Result<Verification> {
    let mut result = Verification::default();
    let (head, file, length) = {
        // Without the lock, the entries could be newer than the head.
        let _lock = match lock(path, FlockArg::LockShared) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None, // a copy
            other => Some(other?),
        };
        let head = match fs::read(beside(path, ".head")) {
            Ok(data) => Head::from_line(&data),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err("it is missing".into()),
            Err(e) => return Err(e),
        };
        let file = match File::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                result.problems.push("The log file is missing.".into());
                return Ok(result);
            }
            other => other?,
        };
        let length = file.metadata()?.len();
        (head, file, length)
    };
    let head = match head {
        Ok(head) => head,
        Err(e) => {
            result.problems.push(format!("The head file is damaged: {e}."));
            return Ok(result);
        }
    };
    if key.is_some_and(|key| !head.mac_is_valid(key)) {
        result.problems.push("The authentication tag of the head is wrong.".into());
    }
    if public_key.is_some_and(|public_key| !head.signature_is_valid(public_key)) {
        result.problems.push("The signature of the head is missing or wrong.".into());
    }
    let reading = read_log(&file, length, &head, key, |_| ())?;
    result.size = reading.tree.size();
    result.problems.extend(reading.problems);
    result.notes.extend(reading.notes);
    if reading.unconfirmed {
        result.problems.push(format!(
            "Entry {} is not covered by the signed head. If a write was just interrupted, the \
             next start of Aegis removes it.",
            result.size
        ));
    }
    Ok(result)
}

/// A log that is open for writing. When `append` returns, the entry is on the disk.
#[derive(Debug)]
pub struct Log {
    path: PathBuf,
    keys: Keys,
    head: Head,
    tree: RootBuilder,
    end: u64,
    removed_unconfirmed: bool,
}

impl Log {
    /// Starts a new log. Fails if one exists.
    pub fn create(path: &Path, keys: Keys) -> Result<Self, Error> {
        let _lock = lock(path, FlockArg::LockExclusive)?;
        if beside(path, ".head").exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(io::Error::from)?;
        let log_id = hex::encode(id);
        let tree = RootBuilder::default();
        let head = Head {
            size: 0,
            root: tree.root(),
            last_hash: genesis_hash(&log_id),
            time_ns: 0,
            mac: [0; 32],
            signature: Vec::new(),
            log_id,
        };
        let mut log =
            Log { path: path.to_owned(), keys, head, tree, end: 0, removed_unconfirmed: false };
        log.save_head(log.head.last_hash)?;
        Ok(log)
    }

    /// Opens an existing log, checks all of it, and passes every entry to `on_entry`.
    pub fn open(path: &Path, keys: Keys, on_entry: impl FnMut(Entry)) -> Result<Self, Error> {
        let _lock = lock(path, FlockArg::LockExclusive)?;
        let damaged = |e| Error::Integrity(vec![format!("The head file is damaged: {e}.")]);
        let head = match fs::read(beside(path, ".head")) {
            Ok(data) => Head::from_line(&data).map_err(damaged)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::Integrity(vec!["The head file is missing.".into()]));
            }
            Err(e) => return Err(e.into()),
        };
        if !head.mac_is_valid(&keys.mac) {
            return Err(damaged("its authentication tag is wrong".into()));
        }
        if !head.signature_is_valid(&keys.signing.verifying_key()) {
            return Err(damaged("it is not signed with the key of this log".into()));
        }
        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::Integrity(vec!["The log file is missing.".into()]));
            }
            other => other?,
        };
        let length = file.metadata()?.len();
        let reading = read_log(&file, length, &head, Some(&keys.mac), on_entry)?;
        if !reading.problems.is_empty() {
            return Err(Error::Integrity(reading.problems));
        }
        if reading.end < length {
            file.set_len(reading.end)?;
            file.sync_all()?;
        }
        Ok(Log {
            path: path.to_owned(),
            keys,
            head,
            tree: reading.tree,
            end: reading.end,
            removed_unconfirmed: reading.unconfirmed,
        })
    }

    /// Whether [`Log::open`] removed a whole entry that the signed head did not count. It is
    /// from a write that a crash interrupted, or from somebody who has only the MAC key.
    pub fn removed_unconfirmed(&self) -> bool {
        self.removed_unconfirmed
    }

    pub fn head(&self) -> &Head {
        &self.head
    }

    /// Bytes on disk.
    pub fn len_bytes(&self) -> u64 {
        self.end
    }

    pub fn append(
        &mut self,
        event_type: &str,
        actor: &str,
        description: &str,
        metadata: Json,
    ) -> Result<Entry, Error> {
        if !metadata.is_valid_metadata() {
            return Err(Error::Unsupported("the metadata of an entry must be an object"));
        }
        if event_type.starts_with(RESERVED) {
            return Err(Error::Unsupported("event types with `tamperlog.` are reserved"));
        }
        let _lock = lock(&self.path, FlockArg::LockExclusive)?;
        let missing = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => Error::Integrity(vec!["A file of it is missing.".into()]),
            _ => e.into(),
        };
        let file = OpenOptions::new().write(true).open(&self.path).map_err(missing)?;
        let on_disk = Head::from_line(&fs::read(beside(&self.path, ".head")).map_err(missing)?);
        if on_disk.as_ref() != Ok(&self.head) || file.metadata()?.len() != self.end {
            return Err(Error::Integrity(vec!["Something else wrote to it.".into()]));
        }
        let mut entry = Entry {
            seq: self.tree.size(),
            id: new_uuid()?,
            time_ns: now_ns(),
            event_type: event_type.to_owned(),
            actor: actor.to_owned(),
            description: description.to_owned(),
            metadata,
            prev_hash: self.head.last_hash,
            entry_hash: [0; 32],
            mac: [0; 32],
        };
        entry.seal(&self.keys.mac);
        let line = entry.to_line();
        if line.len() > MAX_LINE_BYTES {
            return Err(Error::Unsupported("the entry is larger than 1 MB"));
        }
        if let Err(e) = file.write_all_at(line.as_bytes(), self.end).and_then(|()| file.sync_all())
        {
            file.set_len(self.end)?;
            return Err(e.into());
        }
        // The new state counts only once the head is on disk too. Otherwise a caller would
        // get an error for an entry that is in the log.
        let (old_tree, old_end) = (self.tree.clone(), self.end);
        self.tree.add(&entry.entry_hash);
        self.end += line.len() as u64;
        if let Err(e) = self.save_head(entry.entry_hash) {
            (self.tree, self.end) = (old_tree, old_end);
            file.set_len(self.end)?;
            return Err(e.into());
        }
        Ok(entry)
    }

    fn save_head(&mut self, last_hash: Hash) -> io::Result<()> {
        let mut head = Head {
            size: self.tree.size(),
            root: self.tree.root(),
            last_hash,
            time_ns: now_ns(),
            ..self.head.clone()
        };
        head.seal(&self.keys.mac, &self.keys.signing);
        write_atomically(&beside(&self.path, ".head"), head.to_line().as_bytes(), 0o600)?;
        self.head = head;
        Ok(())
    }
}
