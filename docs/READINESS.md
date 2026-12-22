# Readiness

**Status: beta.** Gates 4, 8 and 11 are open. No independent security review
has taken place, and no real USB hardware was used in any test.

| Gate | State | Evidence |
|---|---|---|
| 1. Function | Passed | Every command and page works on the installed package: [tests/vm](../tests/vm), [desktop tests](../aegis-ui/tests). Nothing is simulated in the product |
| 2. Security | Passed | [Threat model](THREAT-MODEL.md) with a test for each promise |
| 3. Safe defaults | Passed | A local socket for root and the group `aegis`, no network. Keys are readable by root only: `test_only_the_right_people_may_decide` |
| 4. Tests | Open | Unit tests, 49 tests in a virtual machine, attack tests and [fuzzing](../fuzz). Coverage is below the goal in one critical file, see below |
| 5. Failure | Passed | Crash during a scan, full disk, wrong settings, disk pulled out, changed log: [test_lifecycle.py](../tests/vm/test_lifecycle.py), [test_devices.py](../tests/vm/test_devices.py). There is no network to lose |
| 6. Build | Passed | Locked dependencies. `make` checks, tests and builds |
| 7. CI | Passed | [Ubuntu 22.04 and 24.04](../.github/workflows/ci.yml), x86-64. No other system is claimed |
| 8. Supply chain | Open until the first release | `cargo audit` and `npm audit` for each change, actions pinned to commits, CodeQL. The [workflow](../.github/workflows/release.yml) for SBOM, checksums and provenance was not run yet, as that needs a tag |
| 9. Operation | Passed | JSON messages, `aegisctl status` as health check, systemd watchdog. Upgrade, going back, backup and restore: [test_lifecycle.py](../tests/vm/test_lifecycle.py) |
| 10. Performance | Passed | See below |
| 11. Release | Open | No release yet |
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

Measured with `tests/coverage.sh` on 22 December 2026, unit tests and the virtual machine (Ubuntu
24.04) together: **90.8 % of the lines and 84.5 % of the regions**. A region is a piece of code without a
branch. Branches themselves can only be counted with an unstable compiler, so they were not.

| Critical code | Lines | Regions |
|---|---|---|
| Classifying devices (`descriptors.rs`) | 91.1 % | 94.9 % |
| Decisions (`guard.rs`) | 95.0 % | 91.7 % |
| Grants for udev (`grant.rs`) | 87.6 % | 85.8 % |
| Access to USB (`usb.rs`) | 95.1 % | 84.9 % |
| Write protection (`disk.rs`) | 89.2 % | 81.7 % |
| Switching on, scanning (`linux.rs`) | 89.6 % | **76.9 %** |

What is missing are mostly answers to errors of the kernel that the tests cannot cause. Two parts
run but are not counted, because their sandbox does not let them write the measurement: the helper
for udev, and the scanner after it has given up its rights.
