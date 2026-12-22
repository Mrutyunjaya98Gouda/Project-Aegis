use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, thread};

use aegis_analysis::worker;
use aegis_common::config::{CONFIG_FILE, Config, Policy};
use aegis_common::protocol::SOCKET;
use aegis_daemon::audit::{Audit, KEY_DIRECTORY, LOG_FILE};
use aegis_daemon::grant::Grants;
use aegis_daemon::guard::Guard;
use aegis_daemon::linux::{Linux, check_kernel};
use aegis_daemon::remembered::{self, Store};
use aegis_daemon::uevent::Events;
use aegis_daemon::usb::Key;
use aegis_daemon::{notify::notify, server, usb};
use anyhow::{Context, bail, ensure};
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::{Gid, Uid, User};

/// The account that scans run as.
const SCANNER: &str = "aegis-scan";
/// How often to look at the devices if nothing seems to happen.
const INTERVAL: Duration = Duration::from_secs(2);
/// The daemon belongs to the boot if it is started within this time.
const BOOT: Duration = Duration::from_secs(180);
const BOOT_LIMIT: Duration = Duration::from_secs(30);

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match arguments.first().map(String::as_str) {
        None => {
            let filter = tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into());
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .init();
            run()
        }
        Some(worker::ARGUMENT) => worker::main(&arguments[1..]),
        Some("--version") => {
            println!("aegis-daemon {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--check") => check().map(|rules| println!("The settings are valid. {rules} rules.")),
        Some(_) => Err(anyhow::anyhow!("usage: aegis-daemon [--check | --version]")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aegis-daemon: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Reads the settings and the rules, and returns the number of rules.
fn check() -> anyhow::Result<usize> {
    let config = Config::load(Path::new(CONFIG_FILE)).map_err(anyhow::Error::msg)?;
    Ok(aegis_analysis::load_rules(&config.scan.rules)?.iter().len())
}

fn scanner() -> anyhow::Result<(Uid, Gid)> {
    match User::from_name(SCANNER)? {
        Some(user) => Ok((user.uid, user.gid)),
        None => bail!("there is no account {SCANNER}"),
    }
}

/// During the boot, gives Linux the time to find all devices that are connected.
fn wait_for_boot_devices(quiet: Duration) -> anyhow::Result<()> {
    let uptime = fs::read_to_string("/proc/uptime")?;
    let uptime: f64 = uptime.split(' ').next().unwrap_or_default().parse()?;
    if uptime > BOOT.as_secs_f64() || Grants::default().is_enforcing() {
        return Ok(());
    }
    let start = Instant::now();
    let find = || Ok::<_, std::io::Error>(usb::devices()?.into_iter().map(|d| d.key).collect());
    let mut known: BTreeSet<Key> = find()?;
    let mut last_change = start;
    // Something that connects again and again must not keep the protection off for ever.
    while last_change.elapsed() < quiet && start.elapsed() < BOOT_LIMIT {
        thread::sleep(Duration::from_millis(100));
        let now = find()?;
        if now != known {
            (known, last_change) = (now, Instant::now());
        }
    }
    Ok(())
}

fn run() -> anyhow::Result<()> {
    ensure!(nix::unistd::geteuid().is_root(), "the daemon must run as root");
    check_kernel()?;
    let config = Config::load(Path::new(CONFIG_FILE)).map_err(anyhow::Error::msg);
    let settle =
        config.as_ref().map_or(Policy::default().boot_settle_secs, |c| c.policy.boot_settle_secs);
    wait_for_boot_devices(Duration::from_secs(settle))?;
    // Before everything that can fail. Without a working daemon, new devices stay off.
    usb::deny_new_devices().context("cannot refuse new USB devices")?;

    // Before the first thread, so that all of them leave these signals to `wait` below.
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals.thread_block()?;

    let config = config?;
    let rules = check()?;
    let mut audit =
        Audit::new(Path::new(LOG_FILE), Path::new(KEY_DIRECTORY), config.audit.max_size_mib << 20);
    if let Err(e) = audit.open() {
        // Protection works without the log. Approvals do not: each needs an entry.
        tracing::error!("{e}");
        audit.warning = Some(format!("Approvals are refused. {e}"));
    }
    let store = Store::load(Path::new(remembered::FILE)).context(remembered::FILE)?;
    let system = Linux::new(config.scan, scanner()?);
    let guard = Guard::new(Box::new(system), config.policy, rules, audit, store);
    // Before looking for the first time, so that no event falls in between.
    let events = Events::open().context("cannot hear about new devices")?;
    let listener = server::listen(Path::new(SOCKET)).context(SOCKET)?;
    guard.start().context("cannot take over the connected devices")?;

    let serving = Arc::clone(&guard);
    thread::spawn(move || server::serve(&listener, &serving));
    let watching = Arc::clone(&guard);
    thread::spawn(move || watch(&watching, &events));
    notify("READY=1");
    tracing::info!(rules, "new USB devices are refused until they are approved");

    let signal = signals.wait()?;
    tracing::info!("stopping after {signal}");
    notify("STOPPING=1");
    guard.stop();
    let _ = fs::remove_file(SOCKET);
    Ok(())
}

fn watch(guard: &Arc<Guard>, events: &Events) {
    loop {
        if let Err(e) = events.wait(INTERVAL) {
            tracing::warn!("cannot wait for devices: {e}");
            thread::sleep(INTERVAL);
        }
        match guard.update() {
            // Only a successful look counts as a sign of life. Otherwise systemd restarts
            // the daemon after a while.
            Ok(()) => notify("WATCHDOG=1"),
            Err(e) => tracing::error!("cannot look at the USB devices: {e}"),
        }
    }
}
