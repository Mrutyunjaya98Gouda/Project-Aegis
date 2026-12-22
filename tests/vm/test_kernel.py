"""The statements about Linux that Aegis is built on (docs/KERNEL.md).

They run without Aegis. If a new kernel behaves differently, these tests show it.
"""

import time

import pytest
from conftest import MIB, digest

PORT = 2
CONTROL = """
import ctypes, fcntl, os, sys
path = sys.argv[1]
number = lambda name: int(open(f"{path}/{name}").read())
node = os.open(f"/dev/bus/usb/{number('busnum'):03}/{number('devnum'):03}", os.O_RDWR)
class Transfer(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint8), ("request", ctypes.c_uint8), ("value", ctypes.c_uint16),
                ("index", ctypes.c_uint16), ("length", ctypes.c_uint16), ("timeout", ctypes.c_uint32),
                ("data", ctypes.c_void_p)]
data = ctypes.create_string_buffer(18)
fcntl.ioctl(node, 0xC0185500, Transfer(0x80, 6, 0x100, 0, 18, 1000, ctypes.addressof(data)))
assert data.raw == open(f"{path}/descriptors", "rb").read(18)
"""


@pytest.fixture(scope="module")
def denied(plain):
    """New devices are refused, on all controllers and on future ones."""
    plain.run(
        "for d in /sys/bus/usb/devices/usb*; do echo 0 > $d/authorized_default; done;"
        "echo 0 > /sys/module/usbcore/parameters/authorized_default"
    )
    return plain


@pytest.fixture
def denied_disk(denied, disk):
    """A disk that was plugged in and is off: (machine, sysfs directory, image)."""
    image = disk()
    name = denied.plug_disk(image, PORT)
    yield denied, f"/sys/bus/usb/devices/{denied.wait_device(PORT)}", image
    denied.unplug(name)


def switch_on(machine, device):
    machine.run(f"echo 1 > {device}/authorized")
    return machine.wait("ls /sys/block | grep ^sd")


def test_without_protection_a_new_disk_is_writable(plain, disk):
    # Shows that the other tests can fail. This one runs first, before the default is changed.
    image = disk()
    before = digest(image)
    name = plain.plug_disk(image, PORT)
    block = plain.wait("ls /sys/block | grep ^sd")
    plain.run(f"dd if=/dev/zero of=/dev/{block} bs=4096 count=1 conv=fsync")
    plain.unplug(name)
    assert digest(image) != before


def test_a_denied_device_has_no_interfaces_but_can_be_read(denied_disk):
    machine, device, _ = denied_disk
    assert machine.out(f"cat {device}/authorized") == "0"
    assert machine.disks() == []
    assert not machine.run(f"ls -d {device}/*:*", check=False).ok
    assert machine.out(f"cat {device}/product") == "QEMU USB HARDDRIVE"
    assert machine.out(f"head -c 2 {device}/descriptors | od -An -tx1") == "12 01"


def test_a_denied_device_answers_through_usbfs(denied_disk):
    machine, device, _ = denied_disk
    machine.python(CONTROL, device)


def test_sysfs_cannot_make_a_disk_read_only(denied_disk):
    # The first version of Aegis tried this.
    machine, device, _ = denied_disk
    block = switch_on(machine, device)
    assert machine.out(f"stat -c %a /sys/block/{block}/ro") == "444"
    assert not machine.run(f"echo 1 > /sys/block/{block}/ro", check=False).ok


def test_the_write_protection_does_not_survive_switching_off(denied_disk):
    machine, device, _ = denied_disk
    block = switch_on(machine, device)
    machine.run(f"blockdev --setro /dev/{block}")
    assert machine.out(f"blockdev --getro /dev/{block} /dev/{block}1").split() == ["1", "1"]
    machine.run(f"echo 0 > {device}/authorized")
    assert machine.disks() == []
    block = switch_on(machine, device)
    assert machine.out(f"blockdev --getro /dev/{block}") == "0"


def test_the_write_protection_also_stops_programs_that_opened_the_disk_before(denied_disk):
    machine, device, image = denied_disk
    before = digest(image)
    block = switch_on(machine, device)
    result = machine.run(
        f"exec 9<>/dev/{block}; blockdev --setro /dev/{block}; head -c 4096 /dev/urandom >&9 && sync",
        check=False,
    )
    assert not result.ok
    assert digest(image) == before


def test_interfaces_can_stay_off_while_the_device_is_on(denied_disk):
    machine, device, _ = denied_disk
    name = device.rsplit("/", 1)[1]
    default = f"/sys/bus/usb/devices/usb{name.split('-')[0]}/interface_authorized_default"
    machine.run(f"echo 0 > {default}; echo 1 > {device}/authorized; echo 1 > {default}")
    time.sleep(2)
    interface = f"{device}/{name}:1.0"
    assert machine.out(f"cat {interface}/bInterfaceClass {interface}/authorized").split() == ["08", "0"]
    assert machine.disks() == []
    assert not machine.run(f"test -e {interface}/driver", check=False).ok
    machine.run(f"echo 1 > {interface}/authorized; echo {name}:1.0 > /sys/bus/usb/drivers/usb-storage/bind")
    machine.wait("ls /sys/block | grep ^sd")


def test_an_open_directory_stays_with_its_device(denied, disk):
    # Another device takes the same name. Access through the old directory must not reach it.
    first = denied.plug_disk(disk("first.img"), PORT)
    name = denied.wait_device(PORT)
    denied.run(
        f"cd /sys/bus/usb/devices/{name}; (while [ ! -e /tmp/go ]; do sleep 0.1; done;"
        "echo 1 > authorized; echo $? > /tmp/result) > /dev/null 2>&1 &"
    )
    inode = denied.out(f"stat -L -c %i /sys/bus/usb/devices/{name}")
    denied.unplug(first)
    second = denied.plug_disk(disk("second.img"), PORT)
    assert denied.wait_device(PORT) == name
    assert denied.out(f"stat -L -c %i /sys/bus/usb/devices/{name}") != inode
    denied.run("touch /tmp/go")
    assert denied.wait("cat /tmp/result") != "0"
    assert denied.attribute(name, "authorized") == "0"
    denied.unplug(second)


def test_a_new_controller_follows_the_kernel_parameter(denied):
    with denied.second_controller():
        defaults = denied.out("cat /sys/bus/usb/devices/usb[34]/authorized_default")
        assert defaults.split() == ["0", "0"]


def test_raw_scsi_commands_get_around_the_write_protection(denied_disk):
    # A limit that the README names. Root can do this, and the udev rules keep others out.
    machine, device, image = denied_disk
    before = digest(image)
    block = switch_on(machine, device)
    machine.run(f"blockdev --setro /dev/{block}")
    generic = machine.wait(f"ls /sys/block/{block}/device/scsi_generic")
    machine.python(
        """
import ctypes, fcntl, os, sys
class Header(ctypes.Structure):
    _fields_ = [("id", ctypes.c_int), ("direction", ctypes.c_int), ("cmd_len", ctypes.c_ubyte),
                ("mx_sb_len", ctypes.c_ubyte), ("iovec", ctypes.c_ushort), ("length", ctypes.c_uint),
                ("data", ctypes.c_void_p), ("cmd", ctypes.c_void_p), ("sense", ctypes.c_void_p),
                ("timeout", ctypes.c_uint), ("flags", ctypes.c_uint), ("pack", ctypes.c_int),
                ("ptr", ctypes.c_void_p), ("status", ctypes.c_ubyte), ("masked", ctypes.c_ubyte),
                ("msg", ctypes.c_ubyte), ("sb_len", ctypes.c_ubyte), ("host", ctypes.c_ushort),
                ("driver", ctypes.c_ushort), ("resid", ctypes.c_int), ("duration", ctypes.c_uint),
                ("info", ctypes.c_uint)]
data = ctypes.create_string_buffer(b"raw" * 170, 512)
write = ctypes.create_string_buffer(bytes([0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0]), 10)
header = Header(id=ord("S"), direction=-2, cmd_len=10, length=512, data=ctypes.addressof(data),
                cmd=ctypes.addressof(write), timeout=5000)
fcntl.ioctl(os.open(sys.argv[1], os.O_RDWR), 0x2285, header)
assert header.status == 0
""",
        f"/dev/{generic}",
    )
    machine.run(f"echo 0 > {device}/authorized")
    assert digest(image) != before


def test_a_changed_card_gets_a_new_sequence_number(denied, disk):
    # The device stays the same. Only the disk inside of it is another one.
    name = denied.plug_disk(disk("first.img"), PORT, removable=True)
    device = f"/sys/bus/usb/devices/{denied.wait_device(PORT)}"
    block = switch_on(denied, device)
    before = denied.out(f"cat /sys/block/{block}/diskseq {device}/devnum").split()
    denied.change_card(name, disk("second.img", size=80 * MIB))
    denied.wait(f"test $(cat /sys/block/{block}/size) = {80 * MIB // 512}", timeout=20)
    after = denied.out(f"cat /sys/block/{block}/diskseq {device}/devnum").split()
    assert after[0] != before[0] and after[1] == before[1]
    denied.unplug(name)
