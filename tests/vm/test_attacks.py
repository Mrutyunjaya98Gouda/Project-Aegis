"""Attempts to get around a promise in ways that a normal use of Aegis never shows."""

import subprocess
import time

import pytest
from conftest import MIB, digest
from gadget import KEYBOARD, Gadget, configuration, device_descriptor

PORT = 4

# Sends a write command to a disk past the kernel's write protection: SG_IO on its node.
SCSI_WRITE = """
import ctypes, fcntl, os, sys
class Header(ctypes.Structure):
    _fields_ = [("interface", ctypes.c_int), ("direction", ctypes.c_int),
        ("command_length", ctypes.c_ubyte), ("sense_length", ctypes.c_ubyte),
        ("iovecs", ctypes.c_ushort), ("length", ctypes.c_uint), ("data", ctypes.c_void_p),
        ("command", ctypes.c_void_p), ("sense", ctypes.c_void_p), ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint), ("id", ctypes.c_int), ("user", ctypes.c_void_p),
        ("status", ctypes.c_ubyte), ("masked", ctypes.c_ubyte), ("message", ctypes.c_ubyte),
        ("sense_written", ctypes.c_ubyte), ("host", ctypes.c_ushort),
        ("driver", ctypes.c_ushort), ("left", ctypes.c_int), ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint)]
node = os.open(sys.argv[1], os.O_RDWR)
data = ctypes.create_string_buffer(b"overwritten" * 40, 512)
command = ctypes.create_string_buffer(bytes([0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0]), 10)
sense = ctypes.create_string_buffer(32)
header = Header(ord("S"), -2, 10, 32, 0, 512, ctypes.addressof(data),
                ctypes.addressof(command), ctypes.addressof(sense), 10000)
fcntl.ioctl(node, 0x2285, header)
sys.exit(header.status or header.host or header.driver)
"""

# The same without the driver of the disk: takes the device away from it, through usbfs.
USB_WRITE = """
import ctypes, fcntl, os, struct, sys
class Disconnect(ctypes.Structure):
    _fields_ = [("interface", ctypes.c_uint), ("flags", ctypes.c_uint),
                ("driver", ctypes.c_char * 256)]
class Bulk(ctypes.Structure):
    _fields_ = [("endpoint", ctypes.c_uint), ("length", ctypes.c_uint),
                ("timeout", ctypes.c_uint), ("data", ctypes.c_void_p)]
def number(direction, code, size):
    return direction << 30 | size << 16 | ord("U") << 8 | code
node = os.open(sys.argv[1], os.O_RDWR)
fcntl.ioctl(node, number(2, 27, ctypes.sizeof(Disconnect)), Disconnect(0, 0, b""))
def send(data):
    buffer = ctypes.create_string_buffer(data, len(data))
    bulk = Bulk(2, len(data), 5000, ctypes.addressof(buffer))
    fcntl.ioctl(node, number(3, 2, ctypes.sizeof(Bulk)), bulk)
send(struct.pack("<IIIBBB16s", 0x43425355, 1, 512, 0, 0, 10,
                 bytes([0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0])))
send((b"overwritten" * 47)[:512])
"""


@pytest.fixture
def plugged(aegis):
    names = []

    def plug(image, **options):
        names.append(aegis.machine.plug_disk(image, PORT, **options))
        return names[-1]

    yield plug
    for name in names:
        aegis.machine.unplug(name)
    aegis.wait_gone(PORT)


def test_an_unapproved_disk_cannot_take_the_name_of_another(aegis, plugged, disk):
    """Whoever mounts by UUID or label would otherwise get the disk of a stranger."""
    machine = aegis.machine
    uuid = machine.out("findmnt -no UUID / || blkid -s UUID -o value /dev/vda")
    link = f"readlink -f /dev/disk/by-uuid/{uuid}"
    assert machine.out(link) == "/dev/vda"
    image = disk()
    subprocess.run(
        ["tune2fs", "-U", uuid, f"{image}?offset={MIB}"], check=True, stdout=subprocess.DEVNULL
    )
    plugged(image, bps=8 * MIB)
    name = machine.wait("ls /sys/block | grep ^sd")
    machine.wait(f"test -e /dev/{name}1")
    machine.run("udevadm settle")
    assert machine.out(link) == "/dev/vda"
    # udev did not even look at what is on it.
    properties = machine.out(f"udevadm info /dev/{name}1")
    assert "ID_FS_" not in properties and "/dev/disk/" not in properties
    device = aegis.wait(PORT, "waiting")
    # Once it is approved, it is a disk like any other.
    aegis.ctl(f"approve {device['id']}")
    machine.run("udevadm settle")
    [name] = machine.disks()
    assert "ID_FS_TYPE=ext4" in machine.out(f"udevadm info /dev/{name}1")


def test_raw_commands_to_a_disk_approved_for_reading_are_refused(aegis, plugged, disk):
    """By an account that may write to disks. For root, this is a documented limit."""
    machine = aegis.machine
    machine.run("usermod -aG disk member")
    image = disk()
    before = digest(image)
    plugged(image)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']}")
    [name] = machine.disks()
    machine.run("udevadm settle")
    assert machine.run(f"head -c 512 /dev/{name}", user="member").ok
    assert not machine.python(SCSI_WRITE, f"/dev/{name}", user="member", check=False).ok
    assert digest(image) == before
    # The attack itself works, as root shows.
    assert machine.python(SCSI_WRITE, f"/dev/{name}").ok
    assert digest(image) != before


def test_usbfs_is_no_way_around_the_write_protection(aegis, plugged, disk):
    """Many packages give accounts access to devices with a certain number, which a disk can
    pretend to have."""
    machine = aegis.machine
    rule = "/etc/udev/rules.d/99-vendor.rules"
    machine.run(f"""echo 'SUBSYSTEM=="usb", ATTR{{idVendor}}=="46f4", MODE="0666"' > {rule}
                    udevadm control --reload""")
    try:
        image = disk()
        before = digest(image)
        plugged(image, driver="usb-storage")
        node = "/dev/bus/usb/$(printf %03d/%03d $(cat /sys/bus/usb/devices/{0}/busnum) " \
               "$(cat /sys/bus/usb/devices/{0}/devnum))"
        device = aegis.wait(PORT, "waiting")
        node = machine.out("echo " + node.format(device["port"]))
        assert not machine.run(f"test -r {node}", user="stranger", check=False).ok
        aegis.ctl(f"approve {device['id']}")
        machine.run("udevadm settle")
        attack = machine.python(USB_WRITE, node, user="stranger", check=False)
        time.sleep(1)
        assert not attack.ok
        assert digest(image) == before
        aegis.ctl(f"eject {device['id']}")
        aegis.ctl(f"approve {device['id']} --read-write")
        machine.run("udevadm settle")
        # Now it may be written to, so the rule of the vendor counts again.
        # Aegis is stopped for a moment, because it switches off a disk that loses its driver.
        machine.run("systemctl kill -s STOP aegis")
        assert machine.python(USB_WRITE, node, user="stranger").ok
        time.sleep(1)
        machine.run("systemctl kill -s CONT aegis")
        assert digest(image) != before
    finally:
        machine.run(f"rm {rule}; udevadm control --reload")


def test_a_device_that_changes_during_the_approval_gains_nothing(aegis):
    """Aegis asks the device once more what it is. It lies until that question is over."""
    printer = (7, 1, 2)

    class Turncoat(Gadget):
        armed = False

        def descriptor(self, kind, index):
            answer = super().descriptor(kind, index)
            # The last question of Aegis is the one for the whole configuration.
            if self.armed and kind == 2 and self.asked[-2:] == [2, 2]:
                self.device = device_descriptor(vendor=0x046d, product=0xc31c)
                self.configurations = [configuration(KEYBOARD)]
                self.armed = False
            return answer

    gadget = Turncoat(device_descriptor(), [configuration(printer)])
    with gadget.plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "waiting")
        gadget.asked.clear()
        gadget.armed = True
        aegis.ctl(f"approve {device['id']}", check=False)
        assert not gadget.armed, "the device never had the chance"
        time.sleep(2)
        port = device["port"]
        shown = aegis.machine.out(f"cat /sys/bus/usb/devices/{port}:*/bInterfaceClass", check=False)
        assert "03" not in shown.split()
        now = aegis.in_port(PORT)
        assert (now["vendor_id"], now["interfaces"]) == (device["vendor_id"], device["interfaces"])
        assert aegis.machine.attribute(port, "idVendor") == "1209"
    aegis.wait_gone(PORT)


def test_ejecting_a_slow_disk_does_not_stop_the_daemon(aegis, plugged, disk):
    """What a program has written may still be in memory. For a slow disk, writing it out
    takes minutes, in which other devices need an answer and systemd a sign of life."""
    machine = aegis.machine
    plugged(disk(), bps=8 * MIB)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']} --read-write")
    [name] = machine.disks()
    machine.write_file("/tmp/write.py", (
        "import os, time\n"
        f"node = os.open('/dev/{name}', os.O_RDWR)\n"
        "for i in range(48): os.pwrite(node, b'x' * (1 << 20), (8 + i) << 20)\n"
        "open('/tmp/written', 'w')\n"
        "time.sleep(600)\n"
    ))
    machine.run("nohup python3 /tmp/write.py > /dev/null 2>&1 &")
    try:
        machine.wait("test -e /tmp/written")
        machine.run(f"nohup aegisctl eject {device['id']} > /dev/null 2>&1 & sleep 0.5")
        start = time.monotonic()
        aegis.ctl("status")
        waited = time.monotonic() - start
        running = machine.run("pgrep -x aegisctl", check=False).ok
        assert waited < 2.5, f"no answer for {waited:.1f} s"
        assert running, "it was over too soon, so this test proves nothing"
        aegis.wait(PORT, "ejected")
        assert machine.disks() == []
    finally:
        machine.run("pkill -f write.py; rm -f /tmp/written", check=False)


def test_a_crash_while_a_device_is_switched_on_does_not_break_the_next_one(aegis):
    machine = aegis.machine
    # What a kill leaves behind in the moment in which interfaces are kept off.
    machine.run("for bus in /sys/bus/usb/devices/usb*; do echo 0 > $bus/interface_authorized_default; done")
    with Gadget(device_descriptor(), [configuration(KEYBOARD)]).plugged(machine, PORT):
        device = aegis.wait(PORT, "waiting")
        aegis.ctl(f"approve {device['id']}")
        machine.wait(f"test -e /sys/bus/usb/devices/{device['port']}:1.0/*/input", timeout=10)
    aegis.wait_gone(PORT)


def test_a_member_cannot_keep_root_from_the_socket(aegis):
    machine = aegis.machine
    machine.run("usermod -aG aegis member")
    code = (
        "import socket, time\n"
        "held = [socket.socket(socket.AF_UNIX) for _ in range(64)]\n"
        "for s in held: s.connect('/run/aegis/aegis.sock')\n"
        "for _ in range(20):\n"
        "    for s in held:\n"
        "        try: s.send(b' ')\n"
        "        except OSError: pass\n"
        "    time.sleep(1)\n"
    )
    machine.write_file("/tmp/hold.py", code)
    machine.run("nohup runuser -u member -- python3 /tmp/hold.py > /dev/null 2>&1 &")
    time.sleep(8)
    try:
        for _ in range(5):
            assert aegis.ctl("status", check=False).status == 0
    finally:
        machine.run("pkill -f hold.py", check=False)


def test_recovery_is_refused_while_the_daemon_only_seems_dead(aegis):
    """It would come back, and undo a part of the recovery."""
    machine = aegis.machine
    machine.run("systemctl kill -s STOP aegis")
    try:
        refused = aegis.ctl("recover", check=False)
        assert refused.status == 2 and "Stop it first" in refused.err
        defaults = machine.out("cat /sys/bus/usb/devices/usb*/authorized_default").split()
        assert defaults == ["0", "0"]
    finally:
        machine.run("systemctl kill -s CONT aegis")
    assert aegis.ctl("status").ok
