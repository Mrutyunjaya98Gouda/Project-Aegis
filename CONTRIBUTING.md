# Contributing

- `make` must pass. For changes to the daemon, the packaging or the udev rules, also
  `make vm-test`. Without KVM that takes about 10 minutes.
- Bring a test that fails without your change. A new promise needs an attack that tries to break it.
- Fail closed: if something is not known, the device stays off.
- What a device sends is hostile. Lengths, names, IDs and contents may all be lies.
- A statement about the kernel belongs in `docs/KERNEL.md`, with a test in `tests/vm/test_kernel.py`.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org).
- After a change to the format of descriptors, requests or the log, run the fuzzer:
  `cargo +nightly fuzz run descriptors fuzz/corpus/descriptors fuzz/seeds/descriptors`

`tests/vm/build-image.sh` downloads Ubuntu packages and needs root. The tests themselves do not.
