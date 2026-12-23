# Aegis

[![CI](https://github.com/Mrutyunjaya98Gouda/Project-Aegis/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Mrutyunjaya98Gouda/Project-Aegis/actions/workflows/ci.yml?query=branch%3Amaster)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

Aegis keeps new USB devices off on Linux until a person approves them. Disks are scanned first,
while the kernel protects them against writing.

A keyboard that types by itself, a "disk" that is also a keyboard, or an infected drive gets to do
nothing before somebody has looked at what it says it is.

> **Status: beta.** All tests use emulated devices. With real hardware, there was only one short
> try by hand with a USB device, which worked. There has been no independent security review. [READINESS.md](docs/READINESS.md) shows what is proven and
> which gates are open.

```console
$ aegisctl list
0316b29f  TRUSTED  QEMU QEMU USB Keyboard
          keyboard, 0627:0001, port 1-1, serial 68284-0000:00:03.0-1
          connected before Aegis was started
798c0990  QUARANTINED  Maker Gadget
          disk + keyboard, 1209:0001, port 1-3, serial 1
          it is a disk and something else: disk, keyboard
4f4fcfc1  WAITING  QEMU QEMU USB HARDDRIVE
          disk, 46f4:0001, port 2-2, serial 1-0000:00:03.0-2
          scan: no rule matched, 64 of 64 MiB read
$ aegisctl approve 4f4fcfc1               # read-only. To allow writing: --read-write
```

## Quick start

For Ubuntu 22.04 and 24.04 on x86-64. **Keep a second way in**, such as SSH, when you try it for the
first time.

```bash
wget https://github.com/Mrutyunjaya98Gouda/Project-Aegis/releases/download/v0.2.0/{aegis_0.2.0_amd64.deb,SHA256SUMS}
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./aegis_0.2.0_amd64.deb
sudo aegisctl status
```

Now plug something in, and run `sudo aegisctl list`. To use it without `sudo`:
`sudo usermod -aG aegis "$USER"`, then log in again.

To remove it: `sudo apt remove aegis`. USB then works as before.

**Locked out?** Restart with the keyboard plugged in, or start with the kernel parameter
`aegis.disable`. More in [OPERATION.md](docs/OPERATION.md).

### Desktop app

![The desktop app with a keyboard that waits for a decision](docs/desktop.png)

*The real app with an imitated device.* Install `aegis-desktop_0.2.0_amd64.deb` from the
[release](https://github.com/Mrutyunjaya98Gouda/Project-Aegis/releases/tag/v0.2.0) in the same way.

### Build it yourself

With [Rust](https://rustup.rs) and `sudo apt install build-essential dpkg-dev`:
`packaging/build-deb.sh`. For the desktop app also Node.js 22 and
`sudo apt install libwebkit2gtk-4.1-dev librsvg2-dev`: `packaging/build-desktop-deb.sh`. The packages
are then in `target/debian`.

## Commands

| Command | |
|---|---|
| `aegisctl status` | Does the protection work? Exit status 0 if it does |
| `aegisctl list` | The connected devices |
| `aegisctl approve ID` | Switch it on. `--read-write` allows writing, `--accept-risk` is needed in quarantine, `--remember` does it by itself next time |
| `aegisctl block ID`, `eject ID`, `rescan ID` | |
| `aegisctl remembered`, `forget KEY` | Devices that need no approval any more |
| `aegisctl log`, `verify-log` | Show the audit log, or check it for changes |
| `aegisctl recover` | Bring back the normal behaviour of USB after the service was stopped |

`list`, `status`, `log` and `remembered` have `--json`.

## How it works

```mermaid
flowchart LR
    new([New device]) --> off[The kernel keeps it off]
    off --> read{What does it say it is?}
    read -->|only a hub| on[On]
    read -->|only a disk| scan[Scan, write-protected] --> offagain[Off again]
    read -->|keyboard, phone, ...| wait[Waits]
    read -->|disk and more, or broken| quarantine[Quarantine]
    offagain -->|no rule matched| wait
    offagain -->|match, or scan failed| quarantine
    wait -->|a person approves| same{Still the same device?}
    quarantine -->|a person accepts the risk| same
    same -->|yes| on2[On. Disks read-only, unless writing was allowed]
    same -->|no| quarantine
```

- **Denied by the kernel.** Aegis sets the default of every USB controller to "not authorised". If
  Aegis stops or crashes, new devices stay off.
- **The scan** reads the raw disk with [YARA](https://virustotal.github.io/yara-x/) rules, in a
  process without privileges, network or files. The disk is never mounted.
- **Decisions** are made by root and members of the group `aegis`, on the command line or in the
  desktop app. A decision is for one connection. The next device in the port is checked again.
- **The audit log** is a signed hash chain. `aegisctl verify-log` notices changed and missing
  entries.

## Evidence

| | |
|---|---|
| Tests in a virtual machine | An ordinary Ubuntu in QEMU, with emulated disks, keyboards, hubs and controllers, and with devices written in Python that lie, change or are broken. On both versions, for each change: [tests/vm](tests/vm) |
| Statements about the kernel | Each has a test: [KERNEL.md](docs/KERNEL.md) |
| Audit log | Checked by the original program of [Tamper-Evident-Logging-System](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System): [audit-format.sh](tests/audit-format.sh) |
| Attacks | What a review found, and how each way is closed: [test_attacks.py](tests/vm/test_attacks.py) |
| Comparison | With USBGuard, run against the same devices, and where that is the better choice: [COMPARISON.md](docs/COMPARISON.md) |
| Fuzzing | Everything that a device, a program or a changed log can send: [fuzz](fuzz) |

## What it does not do

- It does not watch a device after the approval. **A device that changes its behaviour later is not
  caught.**
- **Devices that are connected when it starts are trusted**, so that it cannot lock out the only
  keyboard.
- It is not an antivirus program. Seven rules are included, and compressed, encrypted or fragmented
  files are missed.
- **No software can stop a USB Killer**, which destroys hardware with high voltage.
- Names, serial numbers and IDs are what the device claims. They can be copied.

The [threat model](docs/THREAT-MODEL.md) has the full list, and a test for each promise.

## Development

`make` checks, tests and builds the package. `make vm-test` runs the tests in the virtual machine.
See [CONTRIBUTING.md](CONTRIBUTING.md), and [DECISIONS.md](docs/DECISIONS.md) for the reasons behind
the design.

| Directory | |
|---|---|
| `aegis-daemon` | The service, `aegisctl`, and the helper for udev |
| `aegis-analysis` | The scanner |
| `aegis-audit` | The audit log |
| `aegis-common` | Devices, descriptors, settings and messages |
| `aegis-ui` | The desktop app (Tauri, React) |

MIT licence. Report security problems as described in [SECURITY.md](SECURITY.md).
