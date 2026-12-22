//! The command line.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aegis_common::descriptors::labels;
use aegis_common::device::{Access, Device, Outcome, ScanReport, Status};
use aegis_common::protocol::{Request, Response, SOCKET, call};
use aegis_daemon::audit::{KEY_DIRECTORY, LOG_FILE};
use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(name = "aegisctl", version, about = "Shows and approves USB devices")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show whether the protection works. Exit status 1 if it does not, or needs attention
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List the connected devices
    List {
        #[arg(long)]
        json: bool,
    },
    /// Switch a device on
    Approve(Approve),
    /// Switch a device off at once
    Block { id: String },
    /// Switch a disk off, unless it is in use
    Eject { id: String },
    /// Scan a disk again
    Rescan { id: String },
    /// List the devices that are approved without asking
    Remembered {
        #[arg(long)]
        json: bool,
    },
    /// Ask again for a remembered device (root only)
    Forget { key: String },
    /// Show the newest events, newest first
    Log {
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check the audit log for changes. Exit status 1 if it was changed
    VerifyLog {
        #[arg(default_value = LOG_FILE)]
        file: PathBuf,
        /// Check the signature with this key instead of the secret one
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
    /// Bring back the normal behaviour of USB, after the daemon was stopped (root only)
    Recover {
        /// Also switch on what is connected now
        #[arg(long)]
        connected: bool,
    },
}

#[derive(Args)]
struct Approve {
    id: String,
    /// Allow writing to a disk. Without this, a disk is read-only
    #[arg(long)]
    read_write: bool,
    /// Approve a device that is in quarantine
    #[arg(long)]
    accept_risk: bool,
    /// Approve it by itself next time, in the same port (root only)
    #[arg(long)]
    remember: bool,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("aegisctl: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn ask(request: &Request) -> anyhow::Result<Response> {
    let timeout = Duration::from_secs(match request {
        // The device is switched on, and samples of a disk are read again.
        Request::Approve { .. } => 180,
        _ => 30,
    });
    let response = call(Path::new(SOCKET), request, timeout).map_err(|e| {
        let hint = match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "you are not in the group aegis. An administrator can add you: \
                 sudo usermod -aG aegis NAME. Then log in again"
            }
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                "Aegis is not running. See: systemctl status aegis"
            }
            _ => "no answer from Aegis",
        };
        anyhow::Error::new(e).context(hint)
    })?;
    match response {
        Response::Error { message } => bail!(message),
        response => Ok(response),
    }
}

fn unexpected<T>() -> anyhow::Result<T> {
    bail!("the daemon gave another answer than expected. Do the versions match?")
}

fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Status { json } => return status(json),
        Command::VerifyLog { file, public_key } => return verify_log(&file, public_key.as_deref()),
        Command::List { json } => {
            let Response::Devices { devices } = ask(&Request::Devices)? else {
                return unexpected();
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else if devices.is_empty() {
                println!("No USB devices are connected.");
            } else {
                devices.iter().for_each(print_device);
            }
        }
        Command::Approve(arguments) => approve(arguments)?,
        Command::Block { id } => act(Request::Block { id })?,
        Command::Eject { id } => act(Request::Eject { id })?,
        Command::Rescan { id } => act(Request::Rescan { id })?,
        Command::Remembered { json } => {
            let Response::Remembered { devices } = ask(&Request::Remembered)? else {
                return unexpected();
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else {
                for d in devices {
                    println!(
                        "{}  {:04x}:{:04x}  port {}  {}  {}",
                        d.key,
                        d.vendor_id,
                        d.product_id,
                        d.port,
                        access_text(d.access),
                        d.product
                    );
                }
            }
        }
        Command::Forget { key } => {
            ask(&Request::Forget { key })?;
        }
        Command::Log { lines, json } => {
            let Response::AuditLog { entries } = ask(&Request::AuditLog { limit: lines })? else {
                return unexpected();
            };
            for entry in entries {
                if json {
                    println!("{}", serde_json::to_string(&entry)?);
                } else {
                    println!(
                        "{}  {}  {}: {}",
                        entry.time, entry.actor, entry.event, entry.description
                    );
                    println!("    {}", entry.metadata);
                }
            }
        }
        Command::Recover { connected } => {
            aegis_daemon::recover::recover(connected)?;
            println!("New USB devices work without approval again, until Aegis is started.");
            if !connected {
                println!("Unplug devices that are off, and plug them in again.");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn act(request: Request) -> anyhow::Result<()> {
    let Response::Device { device } = ask(&request)? else { return unexpected() };
    print_device(&device);
    Ok(())
}

fn approve(arguments: Approve) -> anyhow::Result<()> {
    let Response::Devices { devices } = ask(&Request::Devices)? else { return unexpected() };
    let device = devices.iter().find(|device| device.id == arguments.id).with_context(|| {
        format!("there is no device {}. It may have been removed", arguments.id)
    })?;
    let access = match (device.kind, arguments.read_write) {
        (aegis_common::descriptors::Kind::Storage, true) => Access::ReadWrite,
        (aegis_common::descriptors::Kind::Storage, false) => Access::ReadOnly,
        (_, true) => bail!("--read-write is only for disks"),
        (_, false) => Access::Full,
    };
    act(Request::Approve {
        id: arguments.id,
        access,
        accept_risk: arguments.accept_risk,
        remember: arguments.remember,
    })
}

fn access_text(access: Access) -> &'static str {
    match access {
        Access::ReadOnly => "read-only",
        Access::ReadWrite => "read and write",
        Access::Full => "full",
    }
}

fn print_device(device: &Device) {
    let status = match device.status {
        Status::Trusted => "TRUSTED",
        Status::Busy => "BUSY",
        Status::Waiting => "WAITING",
        Status::Quarantined => "QUARANTINED",
        Status::Approved => "APPROVED",
        Status::Blocked => "BLOCKED",
        Status::Ejected => "EJECTED",
    };
    let access = device.access.map(|a| format!(" ({})", access_text(a))).unwrap_or_default();
    let name = match format!("{} {}", device.manufacturer, device.product).trim() {
        "" => "no name".to_owned(),
        name => name.to_owned(),
    };
    println!("{}  {status}{access}  {name}", device.id);
    println!(
        "          {}, {:04x}:{:04x}, port {}{}",
        match labels(&device.interfaces)[..] {
            [] => "unknown function".to_owned(),
            ref labels => labels.join(" + "),
        },
        device.vendor_id,
        device.product_id,
        device.port,
        if device.serial.is_empty() {
            String::new()
        } else {
            format!(", serial {}", device.serial)
        }
    );
    if !device.reason.is_empty() {
        println!("          {}", device.reason);
    }
    if let Some(scan) = &device.scan {
        print_scan(scan);
    }
}

fn print_scan(scan: &ScanReport) {
    const MIB: u64 = 1 << 20;
    let amount = format!("{} of {} MiB read", scan.bytes_read / MIB, scan.bytes_total / MIB);
    match scan.outcome {
        Outcome::Clean => println!("          scan: no rule matched, {amount}"),
        Outcome::Partial => {
            println!("          scan: no rule matched in the part that was read, {amount}")
        }
        Outcome::Failed => println!("          scan: failed, {amount}. {}", scan.error),
        Outcome::Findings => {
            println!("          scan: {} finding(s), {amount}", scan.findings.len());
            for f in &scan.findings {
                println!("            {} at byte {}: {}", f.rule, f.offset, f.description);
            }
        }
    }
}

fn status(json: bool) -> anyhow::Result<ExitCode> {
    let Response::Status(status) = ask(&Request::Status)? else { return unexpected() };
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        let protection =
            if status.enforcing { "New USB devices are refused" } else { "NOT PROTECTED" };
        println!("{protection}. Version {}, running for {} s.", status.version, status.uptime_secs);
        println!("{} scan rules, {} audit log entries.", status.rules, status.audit_entries);
        for warning in &status.warnings {
            println!("Warning: {warning}");
        }
    }
    let good = status.enforcing && status.warnings.is_empty();
    Ok(if good { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn verify_log(file: &Path, public_key: Option<&Path>) -> anyhow::Result<ExitCode> {
    let result = match public_key {
        Some(path) => {
            let key = aegis_audit::load_public_key(path).context("cannot read the public key")?;
            aegis_audit::verify(file, None, Some(&key))
        }
        None => {
            let keys = aegis_audit::Keys::load(Path::new(KEY_DIRECTORY))
                .context("cannot read the keys. Try sudo, or --public-key")?;
            aegis_audit::verify(file, Some(&keys.mac), Some(&keys.signing.verifying_key()))
        }
    }
    .with_context(|| file.display().to_string())?;
    for note in &result.notes {
        println!("Note: {note}");
    }
    for problem in &result.problems {
        println!("PROBLEM: {problem}");
    }
    if result.is_valid() {
        println!("The log is intact. {} entries.", result.size);
        Ok(ExitCode::SUCCESS)
    } else {
        println!("The log was changed or damaged. {} entries were read.", result.size);
        Ok(ExitCode::FAILURE)
    }
}
