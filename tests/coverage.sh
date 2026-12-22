#!/usr/bin/env bash
# Measures which lines the unit tests and the tests in the virtual machine reach together.
# Much of the daemon only runs with a kernel and USB devices, so either one alone says little.
#
# Usage: tests/coverage.sh [PYTEST_ARGUMENT...]      Needs the image of tests/vm.
set -euo pipefail
cd "$(dirname "$0")/.."

export CARGO_TARGET_DIR="$PWD/target/coverage"
PROFILES="$CARGO_TARGET_DIR/profiles"
mkdir -p "$PROFILES"
find "$PROFILES" -name '*.profraw' -delete
# Only for the crates here. The search engine would become many times slower.
printf '#!/bin/sh\nexec "$@" -C instrument-coverage\n' > "$CARGO_TARGET_DIR/rustc-with-coverage"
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
AEGIS_COVERAGE="$PROFILES" python3 -m pytest -q --basetemp="$CARGO_TARGET_DIR/vm-run" \
    "${@:-tests/vm}"

TOOLS="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
find "$PROFILES" -name '*.profraw' > "$CARGO_TARGET_DIR/profiles.txt"
"$TOOLS/llvm-profdata" merge -sparse -f "$CARGO_TARGET_DIR/profiles.txt" \
    -o "$CARGO_TARGET_DIR/all.profdata"
OBJECTS=()
for program in "$CARGO_TARGET_DIR"/release/{aegis-daemon,aegis-udev,aegisctl} "${TESTS[@]}"; do
    OBJECTS+=(--object "$program")
done
"$TOOLS/llvm-cov" report --instr-profile "$CARGO_TARGET_DIR/all.profdata" "${OBJECTS[@]:1}" \
    --ignore-filename-regex '(\.cargo/|rustc/|/tests/|/tests\.rs|/target/)' --summary-only
