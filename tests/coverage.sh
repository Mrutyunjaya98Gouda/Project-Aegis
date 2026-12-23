#!/usr/bin/env bash
# Measures which lines and branches the unit tests and the tests in the virtual machine reach together.
# Much of the daemon only runs with a kernel and USB devices, so either one alone says little.
#
# Usage: tests/coverage.sh      Needs the image of tests/vm. MACHINES=3 run at the same time.
set -euo pipefail
cd "$(dirname "$0")/.."

TOOLS="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
test -x "$TOOLS/llvm-cov" || { echo "First: rustup component add llvm-tools" >&2; exit 1; }

export CARGO_TARGET_DIR="$PWD/target/coverage"
PROFILES="$CARGO_TARGET_DIR/profiles"
mkdir -p "$PROFILES"
find "$PROFILES" -name '*.profraw' -delete
# Only for the crates here. The search engine would become many times slower. Counting
# branches is an unstable part of the compiler, which RUSTC_BOOTSTRAP allows.
printf '#!/bin/sh\nRUSTC_BOOTSTRAP=1 exec "$@" -C instrument-coverage -Z coverage-options=branch\n' \
    > "$CARGO_TARGET_DIR/rustc-with-coverage"
chmod +x "$CARGO_TARGET_DIR/rustc-with-coverage"
export RUSTC_WORKSPACE_WRAPPER="$CARGO_TARGET_DIR/rustc-with-coverage"
export LLVM_PROFILE_FILE="$PROFILES/unit-%4m.profraw"

cargo build --release --locked -p aegis-daemon
mapfile -t TESTS < <(cargo test --release --locked --no-run --message-format=json 2> /dev/null |
    python3 -c 'import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("executable") and message["profile"]["test"]: print(message["executable"])')
cargo test --release --locked

AEGIS_BIN="$CARGO_TARGET_DIR/release" packaging/build-deb.sh
export AEGIS_COVERAGE="$PROFILES"
printf '%s\n' tests/vm/test_{lifecycle,devices,attacks,hostile}.py |
    xargs -P "${MACHINES:-3}" -I {} \
        python3 -m pytest -q --basetemp="$CARGO_TARGET_DIR/run/{}" {}

find "$PROFILES" -name '*.profraw' > "$CARGO_TARGET_DIR/profiles.txt"
"$TOOLS/llvm-profdata" merge -sparse -f "$CARGO_TARGET_DIR/profiles.txt" \
    -o "$CARGO_TARGET_DIR/all.profdata"
OBJECTS=()
for program in "$CARGO_TARGET_DIR"/release/{aegis-daemon,aegis-udev,aegisctl} "${TESTS[@]}"; do
    OBJECTS+=(--object "$program")
done
"$TOOLS/llvm-cov" report --instr-profile "$CARGO_TARGET_DIR/all.profdata" "${OBJECTS[@]:1}" \
    --ignore-filename-regex '(\.cargo/|rustc/|/tests/|/tests\.rs|/target/)' --summary-only
