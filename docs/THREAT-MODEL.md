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
| A program of an ordinary account that sends raw commands to a disk approved for reading | Refused: the nodes for that are closed, whatever number the disk pretends to have | `test_raw_commands_to_a_disk_approved_for_reading_are_refused`, `test_usbfs_is_no_way_around_the_write_protection` |
| A disk with the UUID or label of another one | Gets no name in `/dev/disk` before it is approved, and udev does not look at its file systems | `test_an_unapproved_disk_cannot_take_the_name_of_another` |
| A device that waits until Aegis has asked it for the last time, and then changes | Linux uses what it read when the device was connected | `test_a_device_that_changes_during_the_approval_gains_nothing` |
| A hub that claims to have thousands of ports | After 60 connections in a minute behind one port of the computer, more are neither scanned nor recorded | `a_hub_with_many_ports_cannot_flood_the_log` |
| A member of the group who blocks the socket | Root and the other members still get in | `test_a_member_cannot_keep_root_from_the_socket` |
| An account outside of the group `aegis` | Cannot ask or decide | `test_only_the_right_people_may_decide` |
| Somebody who edits or shortens the log, without the keys | `aegisctl verify-log` fails | `test_the_audit_log_shows_changes` |
| Somebody who has only the MAC key of the log | Cannot add or replace entries, because the head is signed with another key | `the_mac_key_is_not_enough_to_add_entries`, `the_mac_key_is_not_enough_to_replace_the_end` |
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
- **After the approval, a disk can use the UUID or label of another one.** Do not approve a disk
  of a stranger on a computer that mounts by label.
- **Another device in the port after a suspend.** Linux takes a device with the same descriptors and
  serial number for the one from before, and Aegis then does too. This is from the documentation
  of Linux and was not tested.
- **Somebody without keys can put back an older copy of the whole log,** head included. Only a copy
  elsewhere shows that.
- **Faults in the kernel's USB code** that a device reaches before Aegis sees it. The kernel reads
  the descriptors of every device.
- **Root.** Whoever is root can stop Aegis, read its keys and write a new log. To notice that, copy
  the log and the public key to another computer regularly.
- **Thunderbolt, FireWire, SD slots that are not USB**, and other connections.
- Programs of root can send raw SCSI commands to a disk that was approved for reading only.

There has been no independent security review.
