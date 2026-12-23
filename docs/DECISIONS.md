# Decisions

**The daemon was rewritten instead of repaired.** The old one looked at a device 200 ms after the
kernel had switched it on, scanned disks that were not there any more, and reported honey tokens and
sandboxes that did not exist. Its tests did not involve a device. Little was worth keeping.

**Removed without replacement:** entropy as a sign of malware (every photo and archive has a high
one), the "machine learning" of typing (a stub), threat feeds (a stub), honey tokens, the sandbox
that ran `file`, geofences, roles, the monitor of power use, and the Sanitize page with invented
files. Nothing showed that any of them worked.

**USB is denied by the kernel, not by quick reactions.** `authorized_default=0` has no gap that a
device could use. If the daemon dies, new devices stay off.

**No early udev rule for the default.** It could lock out the keyboard during the boot. The daemon
waits until no new device has appeared for 5 seconds, trusts what is there, and then denies.

**Protection stays on when the daemon stops**, but not when it is removed. An attacker who
crashes it gains nothing. `aegisctl recover` and the kernel parameter `aegis.disable` are the ways
back.

**The scan reads the raw disk and does not mount it.** The kernel's file system code was not made
for hostile disks. The price is that fragmented files can be missed.

**The scanner is a separate process** with another account, no network, no privileges and no access
to files (Landlock, resource limits). It is the only part that looks at the contents of a disk.

**YARA-X without its modules.** The modules parse executables and documents. The rules do not need
them, and parsers are where hostile data does its damage.

**Two locks for "read-only".** The kernel's write protection is the promise. The udev rules, which
hide a disk from the desktop, are only there so that nothing tries.

**Members of the group `aegis` may approve; only root may have a device remembered.** A remembered
device needs no person any more. Its identity can be copied, so it is bound to its port, and a disk
is still scanned.

**An event that cannot be logged stops an approval.** Blocking always works, even with a full disk.

**An entry that the signed head does not count is removed at the next start, and never signed.** It
can be from a crash, or from somebody who has only the MAC key, and nothing tells the two apart. The
approval that it may describe is recorded again as `device_stays_on`.

**No node of a device that waits, or of a disk approved for reading, is open to other accounts.** The
write protection of the kernel only covers ordinary writes. The price is that programs which talk
to USB devices directly see a phone or a programmer only once it is approved.

**The log format is that of Tamper-Evident-Logging-System**, written again in Rust in the crate
`aegis-audit`, and checked in CI against the original program and its test vectors. The daemon would
otherwise need Python. The format is final since its version 2.0.0. `FORMAT_VERSION` is checked
when a log is read. Aegis does not know the segments of that format and refuses them.

**Threads instead of an async runtime.** The daemon has few devices and few clients, and blocking
system calls.

**The desktop app has no rights.** It sends the same requests as `aegisctl`. Its page cannot reach
anything but two commands.

**The tests emulate everything.** QEMU runs an ordinary Ubuntu kernel, without KVM, so that CI runs
the same tests as a developer. Devices that lie are written in Python (`tests/vm/gadget.py`).
The tests do not use real hardware.
