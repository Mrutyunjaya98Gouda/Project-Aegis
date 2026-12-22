//! Writes a log with all kinds of text and numbers that Aegis uses, for
//! `tests/audit-format.sh`.

use std::path::Path;

use aegis_audit::json::object;
use aegis_audit::{Keys, Log};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::args().nth(1).ok_or("usage: write DIRECTORY")?;
    let directory = Path::new(&directory);
    let keys = Keys::load_or_create(directory)?;
    let mut log = Log::create(&directory.join("audit.jsonl"), keys)?;
    for i in 0..200u32 {
        // Every character once, from control characters to emoji.
        let text: String = (i * 700..i * 700 + 60).filter_map(char::from_u32).collect();
        log.append(
            "device_connected",
            "aegis",
            &text,
            object([
                ("port", "1-2.3".into()),
                ("text", text.as_str().into()),
                ("bytes", (u64::MAX - u64::from(i)).into()),
                ("busy", i.is_multiple_of(2).into()),
                ("functions", vec!["disk", "keyboard"].into()),
                ("none", Vec::<u64>::new().into()),
            ]),
        )?;
    }
    Ok(())
}
