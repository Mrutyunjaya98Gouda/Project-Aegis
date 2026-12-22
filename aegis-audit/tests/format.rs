//! The published test vectors, and attacks on a log.

use std::fs;
use std::path::{Path, PathBuf};

use aegis_audit::json::{Json, object};
use aegis_audit::{Entry, Error, Head, Keys, Log, load_public_key, verify};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/example.jsonl")
}

fn vector_keys() -> Keys {
    let bytes = |from: u8| std::array::from_fn(|i| from + i as u8);
    Keys { mac: bytes(0), signing: SigningKey::from_bytes(&bytes(0x20)) }
}

#[test]
fn the_published_log_is_accepted() {
    let keys = vector_keys();
    let public_key = keys.signing.verifying_key();
    assert_eq!(
        public_key.as_bytes()[..],
        hex::decode("29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7").unwrap()
    );
    let result = verify(&vectors(), Some(&keys.mac), Some(&public_key)).unwrap();
    assert_eq!((result.size, result.problems), (5, vec![]));
}

#[test]
fn the_published_log_is_rebuilt_byte_for_byte() {
    let keys = vector_keys();
    let text = fs::read_to_string(vectors()).unwrap();
    for line in text.split_inclusive('\n') {
        let mut entry = Entry::from_line(line.as_bytes()).unwrap();
        (entry.entry_hash, entry.mac) = ([0; 32], [0; 32]);
        entry.seal(&keys.mac);
        assert_eq!(entry.to_line(), line);
    }
    let text = fs::read_to_string(vectors().with_extension("jsonl.head")).unwrap();
    let mut head = Head::from_line(text.as_bytes()).unwrap();
    (head.mac, head.signature) = ([0; 32], vec![]);
    head.seal(&keys.mac, &keys.signing);
    assert_eq!(head.to_line(), text);
}

/// A log with `count` entries in a new directory.
fn sample(count: u64) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut log = Log::create(&path, Keys::load_or_create(dir.path()).unwrap()).unwrap();
    for i in 0..count {
        log.append("test", "system", "An event", object([("i", i.into())])).unwrap();
    }
    (dir, path)
}

fn is_intact(path: &Path) -> bool {
    let dir = path.parent().unwrap();
    let keys = Keys::load(dir).unwrap();
    let public_key = load_public_key(&dir.join("audit-public.pem")).unwrap();
    let with_key = verify(path, Some(&keys.mac), None).unwrap().is_valid();
    let with_public_key = verify(path, None, Some(&public_key)).unwrap().is_valid();
    // Opening must refuse whatever verification refuses.
    assert_eq!(Log::open(path, keys, |_| ()).is_ok(), with_key);
    // A changed `mac` changes nothing that the log says, and the format documents that the
    // public key alone does not notice it. Everything else, both must notice.
    assert!(with_public_key || !with_key);
    with_key
}

#[test]
fn a_log_survives_reopening() {
    let (dir, path) = sample(0);
    for i in 0..9 {
        let mut seen = 0;
        let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| seen += 1).unwrap();
        assert_eq!(seen, i);
        log.append("test", "system", "", object([])).unwrap();
        assert!(is_intact(&path));
    }
}

#[test]
fn removing_entries_is_noticed() {
    for keep in 0..5 {
        let (_dir, path) = sample(5);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.split_inclusive('\n').take(keep).collect::<String>()).unwrap();
        assert!(!is_intact(&path), "{keep} of 5 entries were accepted");
    }
}

#[test]
fn a_missing_file_is_noticed() {
    for missing in ["audit.jsonl", "audit.jsonl.head"] {
        let (dir, path) = sample(2);
        fs::remove_file(dir.path().join(missing)).unwrap();
        assert!(!is_intact(&path));
    }
}

#[test]
fn an_older_head_with_its_entries_is_a_known_limit() {
    // A rollback of both files is consistent. Only a copy of a newer head elsewhere shows it.
    let (_dir, path) = sample(3);
    let head_path = path.with_extension("jsonl.head");
    let old = (fs::read(&path).unwrap(), fs::read(&head_path).unwrap());
    let mut log =
        Log::open(&path, Keys::load(path.parent().unwrap()).unwrap(), |_| ()).unwrap();
    log.append("test", "system", "", object([])).unwrap();
    fs::write(&path, old.0).unwrap();
    fs::write(&head_path, old.1).unwrap();
    assert!(is_intact(&path));
}

#[test]
fn an_interrupted_write_is_repaired_at_every_length() {
    let (dir, path) = sample(2);
    let head_path = path.with_extension("jsonl.head");
    let head = fs::read(&head_path).unwrap();
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    log.append("test", "system", "", object([])).unwrap();
    let full = fs::read(&path).unwrap();
    let start = full[..full.len() - 1].iter().rposition(|b| *b == b'\n').unwrap() + 1;
    for length in start..=full.len() {
        fs::write(&path, &full[..length]).unwrap();
        fs::write(&head_path, &head).unwrap();
        let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
        assert_eq!(log.head().size, if length == full.len() { 3 } else { 2 });
        log.append("test", "system", "", object([])).unwrap();
        assert!(is_intact(&path));
    }
}

#[test]
fn a_writer_notices_another_one() {
    let (dir, path) = sample(1);
    let open = || Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    let (mut first, mut second) = (open(), open());
    first.append("test", "system", "", object([])).unwrap();
    assert!(matches!(
        second.append("test", "system", "", object([])),
        Err(Error::Integrity(_))
    ));
}

#[test]
fn a_failed_write_leaves_no_trace() {
    let (dir, path) = sample(2);
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    // The new head cannot be written, because its temporary name is taken by a directory.
    let obstacle = dir.path().join("audit.jsonl.head.tmp");
    fs::create_dir(&obstacle).unwrap();
    assert!(matches!(log.append("test", "system", "", object([])), Err(Error::Io(_))));
    fs::remove_dir(&obstacle).unwrap();
    log.append("test", "system", "", object([])).unwrap();
    assert_eq!(log.head().size, 3);
    assert!(is_intact(&path));
}

#[test]
fn metadata_must_be_an_object() {
    let (dir, path) = sample(0);
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    assert!(matches!(
        log.append("test", "system", "", Json::Null),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn keys_are_private_and_not_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let first = Keys::load_or_create(dir.path()).unwrap();
    let second = Keys::load_or_create(dir.path()).unwrap();
    assert_eq!(first.mac, second.mac);
    assert_eq!(first.signing, second.signing);
    for name in ["audit.key", "audit-signing.pem"] {
        let mode = fs::metadata(dir.path().join(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    assert_eq!(format!("{first:?}"), "Keys(..)");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..Default::default() })]

    #[test]
    fn any_changed_byte_is_noticed(position in any::<prop::sample::Index>(), flip in 1u8..=255) {
        let (_dir, path) = sample(3);
        let mut data = fs::read(&path).unwrap();
        let position = position.index(data.len());
        data[position] ^= flip;
        fs::write(&path, data).unwrap();
        prop_assert!(!is_intact(&path));
    }

    #[test]
    fn records_from_an_attacker_do_not_crash_the_reader(data in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Entry::from_line(&data);
        let _ = Head::from_line(&data);
    }
}
