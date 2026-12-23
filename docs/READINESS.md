# Readiness

**Status: beta.** Gate 4 is open. No independent security review
has taken place. All tests use emulated devices. On 23 December 2026, 0.2.0 was tried once by hand
with a real USB device and worked. Other real devices, and suspend and resume, were not tried.

| Gate | State | Evidence |
|---|---|---|
| 1. Function | Passed | Every command and page works on the installed package: [tests/vm](../tests/vm), [desktop tests](../aegis-ui/tests). Nothing is simulated in the product |
| 2. Security | Passed | [Threat model](THREAT-MODEL.md) with a test for each promise. A review before the release tried to break them, and what worked is closed: [test_attacks.py](../tests/vm/test_attacks.py). The reviewer was another session of the AI that wrote the code, so it was not independent |
| 3. Safe defaults | Passed | A local socket for root and the group `aegis`, no network. Keys are readable by root only: `test_only_the_right_people_may_decide` |
| 4. Tests | Open | Unit tests, 59 tests in a virtual machine and [fuzzing](../fuzz). The branch coverage of three critical files is below the goal of 85 %, see below |
| 5. Failure | Passed | Crash during a scan, full disk, wrong settings, disk pulled out, changed log: [test_lifecycle.py](../tests/vm/test_lifecycle.py), [test_devices.py](../tests/vm/test_devices.py). There is no network to lose |
| 6. Build | Passed | Locked dependencies. `make` checks, tests and builds |
| 7. CI | Passed | [Ubuntu 22.04 and 24.04](../.github/workflows/ci.yml), x86-64. No other system is claimed |
| 8. Supply chain | Passed | `cargo audit` and `npm audit` for each change, actions pinned to commits, CodeQL. The [release](https://github.com/Mrutyunjaya98Gouda/Project-Aegis/releases/tag/v0.2.0) has an SBOM for each part, checksums and a signed provenance. All of them were checked with the published files |
| 9. Operation | Passed | JSON messages, `aegisctl status` as health check, systemd watchdog. Upgrade, going back, backup and restore: [test_lifecycle.py](../tests/vm/test_lifecycle.py) |
| 10. Performance | Passed | See below |
| 11. Release | Passed | [0.2.0](https://github.com/Mrutyunjaya98Gouda/Project-Aegis/releases/tag/v0.2.0), a pre-release, from the [workflow](../.github/workflows/release.yml). The published service passed all 59 tests in the virtual machine (Ubuntu 24.04). Both packages were installed in empty containers of Ubuntu 22.04 and 24.04, where the desktop app started |
| 12. Documentation | Passed | [README](../README.md), [operation](OPERATION.md), [decisions](DECISIONS.md), [kernel](KERNEL.md) |

## Performance

The speed of the scan without a disk that limits it, measured on 22 December 2026 with 4 cores of
an Intel Xeon at 2.10 GHz and 15 GB of memory, in a virtual machine:

| Data | Size | Speed |
|---|---|---|
| Programs and packages for Windows, Python and Node.js | 559 MiB | 729 MiB/s |
| `/usr/share`, Python and Rust sources | 845 MiB | 864 MiB/s |
| Image of the test machine, mostly empty | 3072 MiB | 525 MiB/s |

None of the seven rules matched there, so there was no false alarm. A real USB disk is the limit
in practice. To repeat it with any file:

```bash
cargo run --release -p aegis-analysis --example scan -- rules FILE
```

Load: at most four disks are scanned at the same time, others wait. A hundred quick connections in
one port do not stop the protection
(`test_a_hundred_quick_connections_do_not_stop_the_protection`).

## Coverage

Measured with `tests/coverage.sh` on 23 December 2026, unit tests and the virtual machine (Ubuntu
24.04) together: **94.5 % of the lines and 83.2 % of the branches**.

| Critical code | Lines | Branches |
|---|---|---|
| Classifying devices (`descriptors.rs`) | 93.2 % | 100 % |
| Decisions (`guard.rs`) | 97.9 % | 89.5 % |
| Grants for udev (`grant.rs`) | 100 % | 100 % |
| Audit log (`aegis-audit/src/log.rs`, `record.rs`) | 97.3 %, 100 % | 89.4 %, 100 % |
| Switching on, scanning (`linux.rs`) | 96.1 % | **72.0 %** |
| Access to USB (`usb.rs`) | 97.1 % | **64.7 %** |
| Write protection (`disk.rs`) | 94.4 % | **63.2 %** |

What is missing in the last three are mostly answers to errors of the kernel, and to a device that
disappears between two steps, which the tests cannot cause on demand. Lines of tests inside of these
files are counted too. Two parts run but are not counted, because their sandbox does not let them write
the measurement: the helper for udev, and the scanner after it has given up its rights.
