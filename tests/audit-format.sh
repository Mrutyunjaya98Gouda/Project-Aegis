#!/usr/bin/env bash
# Writes an audit log with Aegis, and lets the original program of the format verify it:
# https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System
# Also compares the test vectors with the published ones.
set -euo pipefail
cd "$(dirname "$0")/.."

COMMIT=2770bafe3fe185ca7a506882479ea41a48a664f6
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git init -q "$WORK/original"
git -C "$WORK/original" fetch -q --depth 1 \
    https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System "$COMMIT"
git -C "$WORK/original" checkout -q FETCH_HEAD
diff "$WORK/original/docs/vectors/example.jsonl" aegis-audit/tests/vectors/example.jsonl
diff "$WORK/original/docs/vectors/example.jsonl.head" aegis-audit/tests/vectors/example.jsonl.head

python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$WORK/original[signing]"
mkdir "$WORK/log"
cargo run --locked -q -p aegis-audit --example write -- "$WORK/log"

"$WORK/venv/bin/python" - "$WORK/log" <<'PYTHON'
import sys
from pathlib import Path

from tamperlog import keys, verify

directory = Path(sys.argv[1])
log = directory / "audit.jsonl"
mac_key = keys.load_mac_key(directory / "audit.key")
public_key = keys.load_public_key(directory / "audit-public.pem")


def check():
    return verify.verify_log(log, key=mac_key, public_key=public_key)


result = check()
assert result.valid and result.size == 200, result
lines = log.read_bytes().splitlines(keepends=True)
log.write_bytes(b"".join(lines[:-1]))
assert not check().valid, "a removed entry was not noticed, so this test proves nothing"
print(f"The original program accepts {result.size} entries written by Aegis.")
PYTHON
