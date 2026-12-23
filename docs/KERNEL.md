# What Aegis relies on

Aegis is built on these statements about Linux. Each has a test in
[`tests/vm/test_kernel.py`](../tests/vm/test_kernel.py) that runs without Aegis, on the kernels
of Ubuntu 22.04 (5.15) and 24.04 (6.8).

| Statement | Used for |
|---|---|
| Without protection, a new disk is on and can be written to at once | The reason for Aegis |
| `authorized_default=0` on a root hub keeps new devices off, also those behind a hub | Default deny |
| `/sys/module/usbcore/parameters/authorized_default` does the same for controllers that appear later | Docks |
| A device that is off has no interfaces and so no driver and no disk, but sysfs still shows its descriptors | Classifying it before it is switched on |
| The file `descriptors` holds what the device said when it was connected. `GET_DESCRIPTOR` through usbfs asks the device again, even while it is off | Noticing a device that changed before the approval |
| `/sys/block/X/ro` cannot be written, not even by root | The old design was wrong. `BLKROSET` is used |
| `BLKROSET` also stops programs that had already opened the disk for writing | No gap between the appearance of a disk and its protection by Aegis |
| The protection of `BLKROSET` is gone after the device was switched off and on | It is set again on every start of a disk |
| With `interface_authorized_default=0`, a device is on while its interfaces are off, and a driver can be chosen for each | Only storage drivers get to see a disk during the scan |
| An open directory in sysfs belongs to its device, and never to a later one in the same port | A decision cannot reach another device |
| Raw SCSI commands through `/dev/sg*` ignore `BLKROSET` | A limit. Aegis gives these nodes to root only |
| A changed card in a reader gets a new `diskseq` | A changed card is scanned again |

These facts have no test of their own in that file:
- Linux announces a new device before it has finished with it. A device that is switched on in
  between is configured a second time, and other drivers may take its new interfaces. In a loop
  that switched devices on as early as possible, that happened in 3 of 12 tries, and in 0 of 12
  tries that waited for the link `driver` first. Aegis waits (`wait_until_known`).
- A disk is in sysfs for a moment before it can be opened, so Aegis tries again. CI showed that on
  5.15.
- Linux takes the interfaces of a device from the descriptors that it read when the device was
  connected, and does not ask again when it is switched on
  (`test_a_device_that_changes_during_the_approval_gains_nothing`).
- `BLKROSET` does not stop `SG_IO` on the disk's own node, if that is open for writing, nor
  transfers through usbfs. Both attacks work in `tests/vm/test_attacks.py` for root. For everybody
  else, Aegis closes the nodes.
- udev sets the owner of most nodes only for the action `add`. So Aegis announces an approved
  device with `add`, as if it was new.
- Linux creates the node of a new disk for root only. udev opens it to others and tells programs
  about it after its rules have run, and those rules set the write protection. In between, a
  program of root could write.
