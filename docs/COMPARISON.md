# Comparison

What Aegis does better than the alternatives, and what they do better. As of 23 December 2026.

## USBGuard

[USBGuard](https://usbguard.github.io/) is the established tool for this on Linux, and the only one
here that was **run**: version 1.1.2 from Ubuntu 24.04 with its own settings, against the same
emulated devices, in the same virtual machine. The newest version, 1.1.4, was not tried.

| | USBGuard | Aegis |
|---|---|---|
| New keyboard | off | off |
| Disk that is also a keyboard | off | off |
| Time until a 64 MiB disk can be approved | 0.8 s | 6.1 s |
| Known pattern on a disk, shown before the approval | no | yes |
| Write to a disk after a plain approval | possible | refused |
| Last line of the audit log deleted | no command to check it | noticed |
| Memory of the service | 11 MiB | 18 MiB |
| New keyboard after the service was stopped | off | off |

To repeat it: `tests/vm/build-image.sh`, `packaging/build-deb.sh`, then
`python3 tests/vm/compare_usbguard.py`. The machine is emulated without KVM, so the times only
compare the two with each other.

**What Aegis adds:** the disk is searched before anybody decides, an approval does not include writing
unless one asks for it, and a shortened log is noticed. Against a new keyboard or a stopped service,
both protect equally well, by the same means of the kernel.

**What USBGuard does better:**
- Rules. A policy can allow devices by number, serial, port, interface or time, and be the same on a
  thousand computers. Aegis can only remember single devices.
- Speed and size. It decides at once, while Aegis reads the disk first and needs more memory.
- Devices that are connected at the start can be checked with the rules. Aegis trusts them.
- Rights for each user and group can be set one by one, and there is an interface for D-Bus and for
  the audit system of Linux.
- It has been used for years, comes with the large distributions, and has had faults found and
  corrected by others. Aegis has no users yet, and no independent review.

If you need rules for many computers, use USBGuard. Both cannot be installed together.

## Others, from their documentation only

| | What it is | Stronger than Aegis | Weaker than Aegis |
|---|---|---|---|
| [usbsas](https://github.com/cea-sec/usbsas) | Reads files from a disk without the kernel's drivers, in confined processes | The kernel never sees the disk or its file system. Works on files, with an external virus scanner | Not made to guard against keyboards and other devices on an ordinary computer |
| [CIRCLean](https://circl.lu/projects/CIRCLean) | A Raspberry Pi that copies documents to a clean disk in a harmless form | The computer never touches the disk. Changes dangerous documents instead of only searching | Needs a second device. Its newest version listed is from 2020 |

A program that searches files, such as an antivirus program, finds much more than the seven rules of
Aegis on the raw disk. It works after the disk is mounted, and does not replace the decision
whether a device may be on.
