"""Installing, stopping, upgrading, recovering and removing."""

import json

import pytest
from conftest import MIB, Aegis

PORT = 2


@pytest.fixture(scope="module")
def aegis(plain):
    return Aegis(plain)


@pytest.fixture(autouse=True)
def independent(aegis):
    """Keeps one test from being the reason that the next one fails."""
    # The tests start the service more often than systemd allows in such a short time.
    aegis.machine.run("systemctl reset-failed aegis", check=False)
    yield
    for name in list(aegis.machine.connected):
        aegis.machine.unplug(name)


@pytest.fixture
def check_normal(aegis, disk):
    """USB behaves as if Aegis had never been there."""

    def check():
        machine = aegis.machine
        defaults = machine.out("cat /sys/bus/usb/devices/usb*/{,interface_}authorized_default").split()
        assert defaults == ["1"] * 4
        assert machine.out("cat /sys/module/usbcore/parameters/authorized_default") == "-1"
        name = machine.plug_disk(disk("normal.img"), PORT)
        block = machine.wait("ls /sys/block | grep ^sd")
        machine.run(f"udevadm settle; dd if=/dev/zero of=/dev/{block} bs=4096 count=1 conv=fsync")
        assert machine.out(f"stat -c %G /dev/{block}") == "disk"
        assert "UDISKS_IGNORE" not in machine.out(f"udevadm info /dev/{block}")
        machine.unplug(name)

    return check


def pid(aegis):
    return aegis.machine.out("systemctl show -P MainPID aegis")


def test_install_twice_and_upgrade(aegis, disk):
    aegis.install()
    assert aegis.ctl("status").ok
    aegis.install()
    assert aegis.ctl("status").ok
    machine = aegis.machine
    # Settings, a decision and the audit log survive an upgrade.
    machine.run("echo '# mine' >> /etc/aegis/aegis.toml")
    approved = machine.plug_disk(disk("approved.img"), PORT)
    waiting = machine.plug("usb-kbd", 3)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']}")
    [block] = machine.disks()
    before = pid(aegis)
    aegis.install("newer.deb")
    assert machine.out("dpkg-query -W -f '${Version}' aegis") == "99.0"
    assert pid(aegis) != before
    assert machine.out("tail -n 1 /etc/aegis/aegis.toml") == "# mine"
    device = aegis.in_port(PORT)
    assert (device["status"], device["access"]) == ("approved", "read_only")
    assert machine.disks() == [block]
    assert machine.out(f"blockdev --getro /dev/{block}") == "1"
    assert aegis.in_port(3)["status"] == "waiting"
    assert aegis.in_port(1)["status"] == "trusted"
    assert aegis.ctl("verify-log").ok
    assert "device_approved" in [e["event"] for e in aegis.events()]
    for name in (approved, waiting):
        machine.unplug(name)


def test_going_back_to_the_older_version(aegis):
    machine = aegis.machine
    machine.run("mountpoint -q /mnt || mount -o ro /dev/vdb /mnt")
    entries = len(aegis.events(1000))
    aegis.install("newer.deb")
    aegis.install("aegis.deb")
    assert machine.out("dpkg-query -W -f '${Version}' aegis") != "99.0"
    assert aegis.ctl("status").ok
    assert len(aegis.events(1000)) > entries
    assert aegis.ctl("verify-log").ok


def test_backup_and_restore(aegis):
    """As described in docs/OPERATION.md."""
    machine = aegis.machine
    machine.run("systemctl stop aegis && cp -a /var/log/aegis /root/log && cp -a /var/lib/aegis /root/lib")
    newest = json.loads(machine.out("tail -n 1 /root/log/audit.jsonl"))["seq"]
    # Everything is lost. A new start makes new keys and a new log.
    machine.run("mkdir -p /lost && mv /var/log/aegis /lost/log && mv /var/lib/aegis /lost/lib")
    machine.run("systemctl start aegis")
    assert aegis.events()[-1]["seq"] == 0
    machine.run("systemctl stop aegis && mv /var/log/aegis /lost/log2 && mv /var/lib/aegis /lost/lib2")
    machine.run("mv /root/log /var/log/aegis && mv /root/lib /var/lib/aegis && systemctl start aegis")
    assert aegis.ctl("status").ok
    assert aegis.events()[0]["seq"] > newest
    assert aegis.ctl("verify-log").ok


def test_a_disk_plugged_in_while_the_daemon_is_stopped_stays_off(aegis, disk):
    machine = aegis.machine
    machine.run("systemctl stop aegis")
    name = machine.plug_disk(disk(), PORT)
    port = machine.wait_device(PORT)
    machine.run("sleep 3")
    assert machine.attribute(port, "authorized") == "0"
    assert machine.disks() == []
    # The daemon deals with it when it is back.
    machine.run("systemctl start aegis")
    aegis.wait(PORT, "waiting")
    machine.unplug(name)


def test_a_crash_during_a_scan_leaves_nothing_open(aegis, disk):
    machine = aegis.machine
    name = machine.plug_disk(disk(), PORT, bps=4 * MIB)
    block = machine.wait("ls /sys/block | grep ^sd")
    machine.wait(f"test $(cat /sys/block/{block}/ro) = 1")
    before = pid(aegis)
    machine.run(f"kill -9 {before}")
    result = machine.run(f"dd if=/dev/zero of=/dev/{block} bs=4096 count=1 conv=fsync", check=False)
    assert not result.ok
    machine.wait(f"p=$(systemctl show -P MainPID aegis); [ $p != 0 ] && [ $p != {before} ] && aegisctl status")
    device = aegis.wait(PORT, "waiting")
    assert device["scan"]["outcome"] == "clean"
    assert machine.disks() == []
    machine.unplug(name)


def test_wrong_settings_keep_devices_off(aegis, disk):
    machine = aegis.machine
    machine.run("cp /etc/aegis/aegis.toml /tmp/good; echo '[scna]' >> /etc/aegis/aegis.toml")
    assert not machine.run("systemctl restart aegis", check=False).ok
    assert "scna" in machine.out("journalctl -u aegis -n 30 -o cat")
    name = machine.plug_disk(disk(), PORT)
    assert machine.attribute(machine.wait_device(PORT), "authorized") == "0"
    machine.run("cp /tmp/good /etc/aegis/aegis.toml; systemctl reset-failed aegis; systemctl restart aegis")
    aegis.wait(PORT, "waiting")
    machine.unplug(name)


def test_a_full_disk_stops_approvals_but_not_the_protection(aegis, disk):
    machine = aegis.machine
    # The audit log gets a small file system of its own.
    machine.run(
        "systemctl stop aegis; mount -t tmpfs -o size=64k,mode=0700 tmpfs /var/log/aegis;"
        "systemctl start aegis; head -c 1M /dev/zero > /var/log/aegis/full || true"
    )
    name = machine.plug_disk(disk(), PORT)
    device = aegis.wait(PORT, "waiting")
    refused = aegis.ctl(f"approve {device['id']}", check=False)
    assert "audit log" in refused.err
    assert machine.disks() == []
    status = aegis.ctl("status", check=False)
    assert status.status == 1 and "Warning" in status.out
    # With space again, it works, and the log is still intact.
    machine.run("unlink /var/log/aegis/full")
    aegis.ctl(f"approve {device['id']}")
    assert aegis.ctl("verify-log").ok
    machine.unplug(name)
    machine.run("systemctl stop aegis; umount /var/log/aegis; systemctl start aegis")


def test_the_recover_command(aegis, check_normal):
    refused = aegis.ctl("recover", check=False)
    assert "Stop it first" in refused.err
    aegis.machine.run("systemctl stop aegis")
    aegis.ctl("recover")
    check_normal()
    aegis.machine.run("systemctl start aegis")
    assert aegis.ctl("status").ok


def test_recovering_from_a_lockout(aegis, disk):
    # What OPERATION.md says for somebody whose keyboard does not work any more.
    machine = aegis.machine
    machine.plug("usb-kbd", PORT)
    keyboard = aegis.wait(PORT, "waiting")
    machine.plug_disk(disk(), 3)
    waiting = aegis.wait(3, "waiting")
    assert not aegis.is_on(keyboard) and not aegis.is_on(waiting)
    machine.run("systemctl stop aegis")
    # Without the option, only devices that are connected from now on work.
    assert "Switched on" not in aegis.ctl("recover").out
    assert not aegis.is_on(keyboard)
    assert aegis.ctl("recover --connected").out.count("Switched on") == 2
    assert aegis.is_on(keyboard) and aegis.is_on(waiting)
    machine.wait("grep -q 'QEMU USB Keyboard' /proc/bus/input/devices && ls /sys/block | grep ^sd")
    machine.run("systemctl start aegis")
    assert aegis.in_port(PORT)["status"] == "trusted"


def test_the_kernel_parameter_disables_the_service(aegis, check_normal):
    aegis.machine.reboot(kernel_args="aegis.disable")
    assert aegis.machine.out("systemctl is-active aegis", check=False) == "inactive"
    check_normal()
    aegis.machine.reboot(kernel_args="")
    aegis.machine.wait("systemctl is-active aegis")
    assert aegis.ctl("status").ok


def test_a_keyboard_that_linux_finds_late_is_not_locked_out(aegis):
    aegis.machine.reboot()
    aegis.machine.wait("systemctl is-active aegis")
    assert aegis.in_port(1)["status"] == "trusted"


def test_remove_and_purge(aegis, check_normal):
    machine = aegis.machine
    machine.run("dpkg -r aegis", timeout=300)
    check_normal()
    assert machine.run("test -e /var/log/aegis/audit.jsonl").ok
    machine.run("dpkg -P aegis")
    left = machine.out(
        "find / -xdev -name '*aegis*' -not -path '/proc/*' -not -path '/sys/*' -not -path '/var/log/journal/*'"
        " -not -path '/usr/lib/modules/*'"
        " -not -path '/etc/hostname'; getent passwd aegis-scan; getent group aegis", check=False
    )
    assert left == ""
    # And back again.
    aegis.install()
    assert aegis.ctl("status").ok
