# Threat model

## Protected
- The computer, against USB devices that act before a person has decided about them.
- The data on a disk that is being scanned or was approved for reading only.
- The record of what was connected and who approved it.

## Attackers, and the test for each promise

| Attacker | Promise | Test |
|---|---|---|
| A device that types by itself | Stays off until approved | `test_a_keyboard_stays_off_until_it_is_approved` |
| A disk that is a keyboard too | Quarantined, never switched on for a scan | `test_a_disk_that_is_also_a_keyboard_is_quarantined`, `test_a_keyboard_in_a_second_configuration_is_seen` |
| A device that changes what it is before the approval | Refused | `test_a_device_that_changes_before_the_approval_is_refused` |
| A disk that shows other data after the scan | Samples that the disk cannot predict are compared. A change outside of them is **not** noticed | `test_content_that_changes_after_the_scan_is_noticed` |
| A second device in the port of an approved one | Checked again | `test_the_next_device_in_the_same_port_is_checked_again` |
| Another card in an approved reader | Off, and scanned again | `test_a_changed_card_in_a_reader_is_checked_again` |
| A device behind a hub or a new dock | Stays off | `test_devices_behind_a_hub_are_checked`, `test_a_controller_added_later_refuses_devices_too` |
| A device with broken descriptors or a hostile name | Quarantined. The name cannot control a terminal or a page | `test_broken_descriptors_are_quarantined`, `test_a_name_cannot_control_the_terminal`, `a device name cannot add to the page` |
| A disk that attacks the scanner | The scanner is a process of another account, without network, files or privileges | `aegis-analysis/src/worker.rs`, checked by the daemon at each start |
| A program that writes to a disk during the scan, or after an approval for reading | Refused by the kernel | `test_nothing_can_write_during_a_scan`, `test_a_disk_approved_for_reading_cannot_be_written` |
| An account outside of the group `aegis` | Cannot ask or decide | `test_only_the_right_people_may_decide` |
| Somebody who edits or shortens the log, without the keys | `aegisctl verify-log` fails | `test_the_audit_log_shows_changes` |
| A crash, a full disk or a wrong setting | New devices stay off | `test_lifecycle.py` |

## Not protected
- **After the approval, a device can do all that its kind can do.** A keyboard that waits a day
  before it types by itself is not noticed. Aegis does not watch approved devices.
- **Devices that are connected when Aegis starts are trusted.** Otherwise it could lock out the
  only keyboard. Somebody who can restart the computer with a device plugged in gets around Aegis.
  Before Aegis starts, during the boot, USB works as usual.
- **A scan with a few rules is not an antivirus program.** Compressed, encrypted or fragmented
  files are missed, and so is everything that no rule describes. A new disk is scanned up to a
  limit, 4 GiB by default. The result shows how much was read.
- **Identity is what the device claims.** Name, serial number and IDs can be copied. This matters
  most for `--remember`, which is therefore bound to the port and only for root.
- **A USB Killer**, which destroys hardware with high voltage. No software can stop it.
- **Faults in the kernel's USB code** that a device reaches before Aegis sees it. The kernel reads
  the descriptors of every device.
- **Root.** Whoever is root can stop Aegis, read its keys and write a new log. To notice that, copy
  the log and the public key to another computer regularly.
- **Thunderbolt, FireWire, SD slots that are not USB**, and other connections.
- Programs of root can send raw SCSI commands to a disk that was approved for reading only.

There has been no independent security review.
