# Needs Rust (rustup.rs), and for the package dpkg-dev. The tests in the virtual machine also
# need: qemu-system-x86 qemu-utils mmdebstrap e2fsprogs fdisk python3-pytest
.PHONY: all test deb vm-test desktop

all: test deb

test:
	cargo fmt --all --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked

deb:
	packaging/build-deb.sh

vm-test: deb
	test -e target/vm/noble/root.qcow2 || sudo tests/vm/build-image.sh
	python3 -m pytest -v tests/vm

desktop:
	packaging/build-desktop-deb.sh
