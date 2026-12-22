//! Scans a file as if it were a disk. For trying out rules, and for measuring the speed:
//!
//!     cargo run --release -p aegis-analysis --example scan -- RULE_DIRECTORY FILE

use std::fs::File;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn main() -> anyhow::Result<()> {
    let [rules, file] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| anyhow::anyhow!("usage: scan RULE_DIRECTORY FILE"))?;
    let rules = aegis_analysis::load_rules(&[PathBuf::from(rules)])?;
    let file = File::open(file)?;
    let size = file.metadata()?.len();
    let started = Instant::now();
    let report =
        aegis_analysis::scan(&rules, &file, size, u64::MAX, Duration::from_secs(3600))?.report;
    let seconds = started.elapsed().as_secs_f64();
    println!("{}", serde_json::to_string_pretty(&report)?);
    println!("{:.0} MiB/s", report.bytes_read as f64 / f64::from(1 << 20) / seconds);
    Ok(())
}
