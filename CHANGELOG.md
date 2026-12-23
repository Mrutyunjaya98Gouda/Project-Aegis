# Changelog

## 0.2.0

A beta for trying out. It was tested with emulated devices only, not with real hardware, and nobody
independent has reviewed its security. The open points: docs/READINESS.md

A new start. Nothing of the settings, the messages or the log of 0.1 can be used.

### Added
- New USB devices stay off until they are approved, also without the daemon and on new controllers.
- Scan of write-protected disks, by a process without privileges.
- Approval for reading only, which the kernel enforces.
- `aegisctl`, Debian packages, recovery, and a kernel parameter that disables the service.
- Signed audit log in the format 2.0.0 of Tamper-Evident-Logging-System.
- Tests with emulated devices in a virtual machine.
- A comparison with USBGuard, which anyone can repeat.

### Fixed
- The write protection never worked, a disk that could not be read counted as clean, and a second
  device in the same port was not checked.
- Only root could use the desktop app.
- The installer could not finish.

### Removed
- Honey tokens, the sandbox, the entropy check, typing analysis, threat feeds, geofences, roles, and
  the Sanitize page. None of them did what they claimed.
