//! Runs a scan in a process of its own.
//!
//! The search engine reads data that an attacker has written. The process that does this
//! has an account of its own, no capabilities, no network and no access to files. All it
//! has is one disk, open for reading, and a pipe for the result.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aegis_common::config;
use aegis_common::descriptors::clean_text;
use anyhow::{Context, bail, ensure};
use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetStatus};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl;
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::Signal;
use nix::unistd::{Gid, Uid, setgroups, setresgid, setresuid};

use crate::Scan;

/// The first argument that makes the daemon's program run as a worker.
pub const ARGUMENT: &str = "scan-worker";
const MAX_RESULT_BYTES: u64 = 1 << 20;
const MAX_FINDINGS: usize = 100;
/// Compiling rules and starting the process is not part of the time for the scan.
const GRACE: Duration = Duration::from_secs(60);

/// Scans a disk in a new process, and waits for the result.
pub fn run(
    disk: File,
    size: u64,
    settings: &config::Scan,
    user: (Uid, Gid),
) -> anyhow::Result<Scan> {
    let limit = match settings.limit_mib {
        0 => u64::MAX,
        mib => mib << 20,
    };
    let mut child = Command::new("/proc/self/exe")
        .arg(ARGUMENT)
        .args([user.0.as_raw(), user.1.as_raw()].map(|id| id.to_string()))
        .args([size, limit, settings.timeout_secs].map(|n| n.to_string()))
        .args(&settings.rules)
        .env_clear()
        .current_dir("/")
        .stdin(disk)
        .stdout(Stdio::piped())
        .spawn()
        .context("the scanner did not start")?;
    let output = child.stdout.take().expect("stdout is a pipe");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        output.take(MAX_RESULT_BYTES).read_to_string(&mut text).map(|_| text)
    });
    let deadline = Instant::now() + Duration::from_secs(settings.timeout_secs) + GRACE;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            // It may hang in the kernel because of the disk. The caller switches the disk
            // off, which ends that, so do not wait for it here.
            child.kill()?;
            std::thread::spawn(move || child.wait());
            bail!("the scanner did not finish in time");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(status.success(), "the scanner ended with {status}");
    let text = reader.join().expect("the reader does not panic")?;
    let mut scan = serde_json::from_str(&text).context("the scanner gave no valid result")?;
    clean(&mut scan);
    Ok(scan)
}

/// A disk may have taken over the scanner, so what it says goes to no terminal unchanged.
fn clean(scan: &mut Scan) {
    let report = &mut scan.report;
    report.error = clean_text(&report.error);
    report.findings.truncate(MAX_FINDINGS);
    for finding in &mut report.findings {
        finding.rule = clean_text(&finding.rule);
        finding.description = clean_text(&finding.description);
    }
}

/// What runs in the new process. `arguments` are those after [`ARGUMENT`].
pub fn main(arguments: &[String]) -> anyhow::Result<()> {
    let [uid, gid, size, limit, timeout, rules @ ..] = arguments else {
        bail!("this is not meant to be started by hand");
    };
    // If memory runs out, end the scan and not the daemon.
    fs::write("/proc/self/oom_score_adj", "1000").context("cannot change the memory priority")?;
    drop_privileges(Uid::from_raw(uid.parse()?), Gid::from_raw(gid.parse()?))?;
    let rules = crate::load_rules(&rules.iter().map(PathBuf::from).collect::<Vec<_>>())?;
    forbid_files()?;
    let disk = File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    let timeout = Duration::from_secs(timeout.parse()?);
    let result = crate::scan(&rules, &disk, size.parse()?, limit.parse()?, timeout)?;
    std::io::stdout().write_all(&serde_json::to_vec(&result)?)?;
    Ok(())
}

fn drop_privileges(uid: Uid, gid: Gid) -> anyhow::Result<()> {
    ensure!(!uid.is_root() && gid.as_raw() != 0, "the scanner must not run as root");
    unshare(CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWIPC | CloneFlags::CLONE_NEWUTS)
        .context("cannot leave the network")?;
    setgroups(&[]).context("cannot leave the groups of root")?;
    setresgid(gid, gid, gid).context("cannot change the group")?;
    setresuid(uid, uid, uid).context("cannot change the account")?;
    ensure!(setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0)).is_err());
    prctl::set_no_new_privs()?;
    prctl::set_pdeathsig(Signal::SIGKILL)?;
    for (resource, limit) in [
        (Resource::RLIMIT_CORE, 0),
        (Resource::RLIMIT_FSIZE, 0),
        (Resource::RLIMIT_NOFILE, 32),
        (Resource::RLIMIT_DATA, 1 << 30),
    ] {
        setrlimit(resource, limit, limit).with_context(|| format!("cannot limit {resource:?}"))?;
    }
    Ok(())
}

/// Files that are open already stay usable. Everything else is out of reach.
fn forbid_files() -> anyhow::Result<()> {
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V3))?
        .create()?
        .restrict_self()?
        .ruleset;
    ensure!(status != RulesetStatus::NotEnforced, "this kernel has no Landlock");
    ensure!(File::open("/").is_err(), "files are still in reach");
    Ok(())
}

#[cfg(test)]
mod tests {
    use aegis_common::device::{Finding, Outcome, ScanReport};

    use super::*;

    #[test]
    fn a_hostile_result_cannot_control_the_terminal() {
        let text = String::from("a\x1b]0;b\x07\nc");
        let finding = Finding { rule: text.clone(), description: text.clone(), offset: 0 };
        let mut scan = Scan {
            report: ScanReport {
                outcome: Outcome::Findings,
                bytes_total: 1,
                bytes_read: 1,
                findings: vec![finding; 5000],
                error: text,
            },
            samples: vec![],
        };
        clean(&mut scan);
        let report = scan.report;
        assert_eq!(report.findings.len(), MAX_FINDINGS);
        for text in [&report.error, &report.findings[0].rule, &report.findings[0].description] {
            assert!(!text.chars().any(char::is_control), "{text:?}");
        }
    }

    #[test]
    fn a_scanner_that_gives_no_result_is_an_error() {
        // The program that starts here is this test, which does not know the argument.
        let disk = tempfile::tempfile().unwrap();
        for limit_mib in [0, 5] {
            let settings = config::Scan { limit_mib, ..Default::default() };
            let user = (Uid::from_raw(1), Gid::from_raw(1));
            let error = run(disk.try_clone().unwrap(), 0, &settings, user).unwrap_err();
            assert!(error.to_string().contains("no valid result"), "{error}");
        }
    }

    #[test]
    fn the_scanner_does_not_run_as_root_or_by_hand() {
        assert!(main(&[]).is_err());
        for (uid, gid) in [(0, 1), (1, 0), (0, 0)] {
            let result = drop_privileges(Uid::from_raw(uid), Gid::from_raw(gid));
            assert!(result.unwrap_err().to_string().contains("must not run as root"));
        }
    }
}
