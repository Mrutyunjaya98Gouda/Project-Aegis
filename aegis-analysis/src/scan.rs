use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use aegis_common::descriptors::clean_text;
use aegis_common::device::{Finding, Outcome, ScanReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CHUNK: usize = 4 << 20;
/// Repeated at the start of the next chunk, so that a match on the border is found if all
/// of its patterns lie within this distance.
const OVERLAP: usize = 64 << 10;
const SAMPLE_BLOCK: u64 = 64 << 10;
const SAMPLES: usize = 64;
const MAX_FINDINGS: usize = 100;

/// The hash of one block, to notice a disk that shows other data later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub report: ScanReport,
    pub samples: Vec<Sample>,
}

/// Block numbers that the disk cannot predict. The first block is always one of them.
fn choose_blocks(length: u64) -> io::Result<Vec<u64>> {
    let blocks = length.div_ceil(SAMPLE_BLOCK);
    let mut random = [0u8; SAMPLES * 8];
    getrandom::fill(&mut random)?;
    let mut chosen: Vec<u64> = if blocks <= SAMPLES as u64 {
        (0..blocks).collect()
    } else {
        random.as_chunks().0.iter().map(|b| u64::from_le_bytes(*b) % blocks).collect()
    };
    if let Some(first) = chosen.first_mut() {
        *first = 0;
    }
    chosen.sort_unstable();
    chosen.dedup();
    Ok(chosen)
}

/// Reads up to `limit` of the `size` bytes of a disk. An error while reading ends the scan
/// as failed, with what was found until then.
pub fn scan(
    rules: &yara_x::Rules,
    disk: &File,
    size: u64,
    limit: u64,
    timeout: Duration,
) -> io::Result<Scan> {
    let deadline = Instant::now() + timeout;
    let length = size.min(limit);
    let mut report = ScanReport {
        outcome: Outcome::Failed,
        bytes_total: size,
        bytes_read: 0,
        findings: Vec::new(),
        error: String::new(),
    };
    let mut samples = Vec::new();
    if size == 0 {
        report.error = "there is no medium in the drive".into();
        return Ok(Scan { report, samples });
    }
    let mut blocks = choose_blocks(length)?.into_iter().peekable();
    let mut buffer = vec![0u8; OVERLAP + CHUNK];
    let mut kept = 0;
    let mut offset = 0;
    while offset < length && Instant::now() < deadline {
        let new = CHUNK.min((length - offset) as usize);
        if let Err(e) = disk.read_exact_at(&mut buffer[kept..kept + new], offset) {
            report.error = format!("cannot read at byte {offset}: {e}");
            break;
        }
        let end = offset + new as u64;
        while let Some(block) = blocks.next_if(|block| block * SAMPLE_BLOCK < end) {
            let start = block * SAMPLE_BLOCK;
            let sample_length = SAMPLE_BLOCK.min(length - start);
            let at = kept + (start - offset) as usize;
            samples.push(Sample {
                offset: start,
                length: sample_length,
                sha256: hex::encode(Sha256::digest(&buffer[at..at + sample_length as usize])),
            });
        }
        let base = offset - kept as u64;
        if let Err(e) = search(rules, &buffer[..kept + new], base, deadline, &mut report.findings) {
            report.error = format!("the search failed at byte {offset}: {e}");
            break;
        }
        report.bytes_read = end;
        offset = end;
        let filled = kept + new;
        kept = OVERLAP.min(filled);
        buffer.copy_within(filled - kept..filled, 0);
    }
    report.outcome = if !report.findings.is_empty() {
        Outcome::Findings
    } else if !report.error.is_empty() || report.bytes_read == 0 {
        if report.error.is_empty() {
            report.error = "nothing was read before the time was over".into();
        }
        Outcome::Failed
    } else if report.bytes_read < size {
        Outcome::Partial
    } else {
        Outcome::Clean
    };
    Ok(Scan { report, samples })
}

fn search(
    rules: &yara_x::Rules,
    data: &[u8],
    base: u64,
    deadline: Instant,
    findings: &mut Vec<Finding>,
) -> Result<(), yara_x::ScanError> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(
        deadline.saturating_duration_since(Instant::now()).max(Duration::from_secs(1)),
    );
    for rule in scanner.scan(data)?.matching_rules() {
        let name = rule.identifier();
        if findings.len() >= MAX_FINDINGS || findings.iter().any(|f| f.rule == name) {
            continue;
        }
        let first = rule.patterns().flat_map(|p| p.matches()).map(|m| m.range().start).min();
        let description = rule.metadata().find_map(|(key, value)| match value {
            yara_x::MetaValue::String(text) if key == "description" => Some(clean_text(text)),
            _ => None,
        });
        findings.push(Finding {
            rule: name.to_owned(),
            description: description.unwrap_or_default(),
            offset: base + first.unwrap_or(0) as u64,
        });
    }
    Ok(())
}

/// Reads the sampled blocks again and counts those that differ.
pub fn changed_samples(disk: &File, samples: &[Sample]) -> io::Result<usize> {
    let mut changed = 0;
    for sample in samples {
        let mut data = vec![0; sample.length.min(SAMPLE_BLOCK) as usize];
        disk.read_exact_at(&mut data, sample.offset)?;
        if hex::encode(Sha256::digest(&data)) != sample.sha256 {
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::Path;

    const MARKER: &[u8] = b"AEGIS-HARMLESS-TEST-MARKER-5f1c0d2e";
    const LONG: Duration = Duration::from_secs(60);
    const MIB: u64 = 1 << 20;

    fn rules() -> yara_x::Rules {
        crate::load_rules(&[Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules")]).unwrap()
    }

    fn disk(size: u64, content: &[(u64, &[u8])]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.set_len(size).unwrap();
        for (offset, data) in content {
            file.write_all_at(data, *offset).unwrap();
        }
        file.flush().unwrap();
        file
    }

    fn report(size: u64, limit: u64, content: &[(u64, &[u8])]) -> ScanReport {
        scan(&rules(), &disk(size, content), size, limit, LONG).unwrap().report
    }

    #[test]
    fn a_marker_is_found_wherever_it_is() {
        let size = 9 * MIB + 1000;
        let end = size - MARKER.len() as u64;
        // Including both sides of a border between two chunks, and across it.
        for offset in [0, 1 << 20, 4 * MIB - 40, 4 * MIB - 10, 4 * MIB, 8 * MIB - 1, end] {
            let report = report(size, u64::MAX, &[(offset, MARKER)]);
            assert_eq!(report.outcome, Outcome::Findings);
            assert_eq!(report.findings.len(), 1, "a match in the overlap must count once");
            assert_eq!(report.findings[0].offset, offset);
            assert_eq!(report.bytes_read, size);
        }
    }

    #[test]
    fn a_limit_is_reported_and_never_clean() {
        let report = report(9 * MIB, 5 * MIB, &[(8 * MIB, MARKER)]);
        assert_eq!(report.outcome, Outcome::Partial);
        assert_eq!((report.bytes_read, report.bytes_total), (5 * MIB, 9 * MIB));
    }

    #[test]
    fn a_whole_empty_disk_is_clean() {
        assert_eq!(report(5 * MIB, u64::MAX, &[]).outcome, Outcome::Clean);
        assert_eq!(report(512, u64::MAX, &[]).outcome, Outcome::Clean);
    }

    #[test]
    fn what_cannot_be_read_is_never_clean() {
        assert_eq!(report(0, u64::MAX, &[]).outcome, Outcome::Failed);
        // The disk is smaller than it says.
        let scan = scan(&rules(), &disk(5 * MIB, &[]), 9 * MIB, u64::MAX, LONG).unwrap();
        assert_eq!(scan.report.outcome, Outcome::Failed);
        assert_eq!(scan.report.bytes_read, 4 * MIB);
        assert!(!scan.report.error.is_empty());
    }

    #[test]
    fn no_time_is_never_clean() {
        let scan = scan(&rules(), &disk(MIB, &[]), MIB, u64::MAX, Duration::ZERO).unwrap();
        assert_eq!(scan.report.outcome, Outcome::Failed);
    }

    #[test]
    fn a_finding_before_an_error_is_kept() {
        let disk = disk(5 * MIB, &[(10, MARKER)]);
        let scan = scan(&rules(), &disk, 9 * MIB, u64::MAX, LONG).unwrap();
        assert_eq!(scan.report.outcome, Outcome::Findings);
        assert!(!scan.report.error.is_empty());
    }

    #[test]
    fn samples_notice_other_content() {
        let size = 100 * MIB;
        let file = disk(size, &[]);
        let scan = scan(&rules(), &file, size, u64::MAX, LONG).unwrap();
        assert!(scan.samples.len() > SAMPLES / 2 && scan.samples[0].offset == 0);
        assert_eq!(changed_samples(&file, &scan.samples).unwrap(), 0);
        file.write_all_at(b"x", 100).unwrap();
        assert_eq!(changed_samples(&file, &scan.samples).unwrap(), 1);
        file.set_len(MIB).unwrap();
        assert!(changed_samples(&file, &scan.samples).is_err());
    }

    #[test]
    fn small_disks_are_sampled_completely() {
        let size = 3 * SAMPLE_BLOCK + 512;
        let scan = scan(&rules(), &disk(size, &[]), size, u64::MAX, LONG).unwrap();
        assert_eq!(scan.samples.iter().map(|s| s.length).sum::<u64>(), size);
    }

    #[test]
    fn rules_with_errors_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(crate::load_rules(&[dir.path().into()]).is_err(), "no rules at all");
        assert!(crate::load_rules(&[dir.path().join("missing")]).is_err());
        std::fs::write(dir.path().join("a.yar"), "rule a { condition: true }").unwrap();
        assert_eq!(crate::load_rules(&[dir.path().into()]).unwrap().iter().len(), 1);
        std::fs::write(dir.path().join("b.yar"), "rule b { condition: }").unwrap();
        assert!(crate::load_rules(&[dir.path().into()]).is_err());
    }

    #[test]
    fn a_flood_of_findings_is_cut() {
        let dir = tempfile::tempdir().unwrap();
        let rules: String = (0..MAX_FINDINGS + 20)
            .map(|n| format!("rule r{n} {{ meta: other = \"x\" number = 1 condition: true }}\n"))
            .collect();
        std::fs::write(dir.path().join("a.yar"), rules).unwrap();
        let rules = crate::load_rules(&[dir.path().into()]).unwrap();
        let report = scan(&rules, &disk(512, &[]), 512, u64::MAX, LONG).unwrap().report;
        assert_eq!(report.findings.len(), MAX_FINDINGS);
        assert!(report.findings.iter().all(|f| f.description.is_empty() && f.offset == 0));
    }
}
