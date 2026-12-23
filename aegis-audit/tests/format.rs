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
    let mut log = Log::open(&path, Keys::load(path.parent().unwrap()).unwrap(), |_| ()).unwrap();
    log.append("test", "system", "", object([])).unwrap();
    fs::write(&path, old.0).unwrap();
    fs::write(&head_path, old.1).unwrap();
    assert!(is_intact(&path));
}

/// What somebody can write who has stolen the MAC key, but not the signing key.
fn forge(path: &Path, mac: &[u8; 32], event_type: &str, count: usize) {
    let head = Head::from_line(&fs::read(path.with_extension("jsonl.head")).unwrap()).unwrap();
    let mut text = fs::read_to_string(path).unwrap();
    let mut prev_hash = head.last_hash;
    for i in 0..count as u64 {
        let mut entry = Entry {
            seq: head.size + i,
            id: "00000000-0000-4000-8000-000000000000".into(),
            time_ns: 1,
            event_type: event_type.into(),
            actor: "nobody".into(),
            description: "Never happened".into(),
            metadata: object([]),
            prev_hash,
            entry_hash: [0; 32],
            mac: [0; 32],
        };
        entry.seal(mac);
        prev_hash = entry.entry_hash;
        text += &entry.to_line();
    }
    fs::write(path, text).unwrap();
}

#[test]
fn the_mac_key_is_not_enough_to_add_entries() {
    for count in [1, 2, 3] {
        let (dir, path) = sample(3);
        let keys = Keys::load(dir.path()).unwrap();
        forge(&path, &keys.mac, "forged", count);
        let public_key = keys.signing.verifying_key();
        for key in [Some(&keys.mac), None] {
            let result = verify(&path, key, Some(&public_key)).unwrap();
            assert!(!result.is_valid(), "{count} forged entries were accepted");
        }
        // The next writer must not sign them either.
        let mut seen = Vec::new();
        let opened = Log::open(&path, keys, |entry| seen.push(entry.event_type));
        assert!(!seen.contains(&"forged".to_owned()));
        match opened {
            // A crash leaves one entry at most, and no caller was told that it is there.
            Ok(log) => assert_eq!((count, log.head().size), (1, 3)),
            Err(e) => assert!(count > 1 && matches!(e, Error::Integrity(_))),
        }
        assert_eq!(count == 1, !fs::read_to_string(&path).unwrap().contains("forged"));
        assert_eq!(count == 1, is_intact(&path));
    }
}

#[test]
fn the_mac_key_is_not_enough_to_replace_the_end() {
    // The thief puts an old signed head back and writes everything after it again.
    let (dir, path) = sample(2);
    let head_path = path.with_extension("jsonl.head");
    let old = (fs::read(&path).unwrap(), fs::read(&head_path).unwrap());
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    log.append("evidence", "system", "", object([])).unwrap();
    fs::write(&path, old.0).unwrap();
    fs::write(&head_path, old.1).unwrap();
    let keys = Keys::load(dir.path()).unwrap();
    forge(&path, &keys.mac, "forged", 1);
    let public_key = keys.signing.verifying_key();
    assert!(!verify(&path, Some(&keys.mac), Some(&public_key)).unwrap().is_valid());
}

#[test]
fn a_writer_does_not_continue_after_a_head_that_it_did_not_sign() {
    // The thief of the MAC key makes a new head. Continuing would sign what it says.
    let (dir, path) = sample(2);
    let head_path = path.with_extension("jsonl.head");
    let keys = Keys::load(dir.path()).unwrap();
    let mut head = Head::from_line(&fs::read(&head_path).unwrap()).unwrap();
    head.seal(&keys.mac, &SigningKey::from_bytes(&[9; 32]));
    let by_another_key = head.signature.clone();
    for signature in [by_another_key, vec![7; 64], Vec::new()] {
        head.signature = signature;
        fs::write(&head_path, head.to_line()).unwrap();
        let keys = Keys::load(dir.path()).unwrap();
        assert!(matches!(Log::open(&path, keys, |_| ()), Err(Error::Integrity(_))));
    }
}

#[test]
fn a_log_with_segments_is_not_read_as_a_single_file() {
    // A finished file of a rotated log. What follows it is in files that Aegis does not know.
    let path = vectors().with_file_name("rotated.jsonl");
    let keys = vector_keys();
    let public_key = keys.signing.verifying_key();
    assert!(!verify(&path, Some(&keys.mac), Some(&public_key)).unwrap().is_valid());
    // Nor may a writer make such an entry, or continue behind one.
    let (dir, path) = sample(1);
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    let refused = log.append("tamperlog.close", "tamperlog", "", object([]));
    assert!(matches!(refused, Err(Error::Unsupported(_))));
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
        assert_eq!(log.removed_unconfirmed(), length == full.len());
        // Also a whole entry. Its writer was never told that it is there.
        assert_eq!(log.head().size, 2);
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
    assert!(matches!(second.append("test", "system", "", object([])), Err(Error::Integrity(_))));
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
    assert!(matches!(log.append("test", "system", "", Json::Null), Err(Error::Unsupported(_))));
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

#[test]
fn a_new_log_never_replaces_one() {
    for keep in ["audit.jsonl", "audit.jsonl.head"] {
        let (dir, path) = sample(1);
        for name in ["audit.jsonl", "audit.jsonl.head"] {
            if name != keep {
                fs::remove_file(dir.path().join(name)).unwrap();
            }
        }
        let before = fs::read(dir.path().join(keep)).unwrap();
        assert!(Log::create(&path, Keys::load(dir.path()).unwrap()).is_err());
        assert_eq!(fs::read(dir.path().join(keep)).unwrap(), before);
    }
}

#[test]
fn an_entry_that_is_too_large_is_refused() {
    let (dir, path) = sample(1);
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    let large = "x".repeat(1 << 20);
    assert!(matches!(log.append("test", "me", &large, object([])), Err(Error::Unsupported(_))));
    log.append("test", "me", "", object([])).unwrap();
    assert!(is_intact(&path));
    // Nor is one read.
    assert!(Entry::from_line(format!("{large}\n").as_bytes()).unwrap_err().contains("too long"));
}

#[test]
fn a_full_disk_is_an_error_and_leaves_no_trace() {
    let (dir, path) = sample(0);
    let mut log = Log::open(&path, Keys::load(dir.path()).unwrap(), |_| ()).unwrap();
    let kept = dir.path().join("kept");
    fs::rename(&path, &kept).unwrap();
    std::os::unix::fs::symlink("/dev/full", &path).unwrap();
    assert!(matches!(log.append("test", "me", "", object([])), Err(Error::Io(_))));
    fs::rename(&kept, &path).unwrap();
    assert_eq!(log.append("test", "me", "", object([])).unwrap().seq, 0);
    assert!(is_intact(&path));
}

#[test]
fn a_damaged_head_is_named() {
    let (dir, path) = sample(2);
    let head_path = path.with_extension("jsonl.head");
    fs::write(&head_path, "{}\n").unwrap();
    let keys = || Keys::load(dir.path()).unwrap();
    let result = verify(&path, Some(&keys().mac), None).unwrap();
    assert!(result.problems[0].contains("head file is damaged"));
    assert!(matches!(Log::open(&path, keys(), |_| ()), Err(Error::Integrity(_))));
    // The signature is right, but the other key is not the one of this log.
    let (dir_of_other, other) = sample(2);
    let mut mixed = Keys::load(dir_of_other.path()).unwrap();
    mixed.mac[31] ^= 1;
    assert!(matches!(Log::open(&other, mixed, |_| ()), Err(Error::Integrity(_))));
    // What cannot be read at all is another kind of error, and never a pass.
    fs::remove_file(&head_path).unwrap();
    fs::create_dir(&head_path).unwrap();
    assert!(verify(&path, Some(&keys().mac), None).is_err());
    assert!(matches!(Log::open(&path, keys(), |_| ()), Err(Error::Io(_))));
}

#[test]
fn a_log_is_only_valid_with_its_own_keys() {
    let (dir, path) = sample(12);
    // One bit of the key is wrong.
    let mut mac = Keys::load(dir.path()).unwrap().mac;
    mac[31] ^= 1;
    let other = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let by_mac = verify(&path, Some(&mac), None).unwrap();
    // The head and ten entries. More would say nothing new.
    assert_eq!(by_mac.problems.len(), 11);
    assert_eq!(verify(&path, None, Some(&other)).unwrap().problems.len(), 1);
}

#[test]
fn a_copy_can_be_checked_where_nothing_can_be_written() {
    let (dir, path) = sample(2);
    let copy = tempfile::tempdir().unwrap();
    for name in ["audit.jsonl", "audit.jsonl.head"] {
        fs::copy(dir.path().join(name), copy.path().join(name)).unwrap();
    }
    let keys = Keys::load(dir.path()).unwrap();
    let copied = copy.path().join("audit.jsonl");
    assert!(verify(&copied, Some(&keys.mac), None).unwrap().is_valid());
    assert_eq!(fs::read_dir(copy.path()).unwrap().count(), 2, "checking left a file behind");
    assert!(path.exists());
}

#[test]
fn every_field_of_a_record_is_checked() {
    let entry = fs::read_to_string(vectors()).unwrap();
    let entry = entry.split_inclusive('\n').next().unwrap();
    let head = fs::read_to_string(vectors().with_extension("jsonl.head")).unwrap();
    let parse = |text: &str| aegis_audit::json::parse(text.trim_end().as_bytes()).unwrap();
    let try_with = |record: &str, name: &str, value: Option<Json>| {
        let Json::Object(mut fields) = parse(record) else { panic!("not an object") };
        match value {
            Some(value) => fields.insert(name.into(), value),
            None => fields.remove(name),
        };
        let line = Json::Object(fields).to_canonical() + "\n";
        if record == entry {
            Entry::from_line(line.as_bytes()).map(drop)
        } else {
            Head::from_line(line.as_bytes()).map(drop)
        }
    };
    for record in [entry, &head] {
        let Json::Object(fields) = parse(record) else { panic!("not an object") };
        for (name, value) in &fields {
            assert!(try_with(record, name, Some(value.clone())).is_ok());
            assert!(try_with(record, name, None).is_err(), "without {name}");
            assert!(try_with(record, name, Some(Json::Null)).is_err(), "{name} is null");
        }
        assert!(try_with(record, "more", Some(Json::Null)).is_err());
        assert!(try_with(record, "v", Some(3.into())).unwrap_err().contains("version 3"));
        assert!(try_with(record, "time_ns", Some(u64::MAX.into())).is_err());
    }
    let upper = "AB".repeat(32);
    for hash in ["", "ab", "xy", &upper, &"ab".repeat(33)] {
        assert!(try_with(entry, "mac", Some(hash.into())).is_err(), "{hash}");
        assert!(try_with(&head, "root", Some(hash.into())).is_err(), "{hash}");
        assert!(try_with(&head, "log_id", Some(hash.into())).is_err(), "{hash}");
    }
    for signature in ["ab", "xy", &upper] {
        assert!(try_with(&head, "signature", Some(signature.into())).is_err(), "{signature}");
    }
    assert!(try_with(&head, "signature", Some("".into())).is_ok(), "a log without signatures");
    for line in [entry.trim_end(), "[]\n", "\n", ""] {
        assert!(Entry::from_line(line.as_bytes()).is_err());
    }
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
