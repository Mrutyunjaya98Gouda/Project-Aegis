use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, bail};

/// Compiles every `*.yar` file in some directories. A directory may be missing, but a rule
/// that does not compile is an error: a scan with fewer rules than expected looks the same
/// as a scan without findings.
pub fn load(directories: &[PathBuf]) -> anyhow::Result<yara_x::Rules> {
    let mut compiler = yara_x::Compiler::new();
    for file in files(directories)? {
        let source = fs::read_to_string(&file).with_context(|| file.display().to_string())?;
        let namespace = file.display().to_string();
        compiler
            .new_namespace(&namespace)
            .add_source(source.as_str())
            .with_context(|| format!("{namespace} has an error"))?;
    }
    let rules = compiler.build();
    if rules.iter().len() == 0 {
        bail!("there are no YARA rules in {directories:?}");
    }
    Ok(rules)
}

fn files(directories: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for directory in directories {
        let entries = match fs::read_dir(directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            other => other.with_context(|| directory.display().to_string())?,
        };
        for entry in entries {
            let path = entry?.path();
            if path.extension() == Some(OsStr::new("yar")) {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}
