"""What Aegis promises, tried with emulated devices.

Each disk is a file of the computer that runs the tests. Whether something was written to
it is decided by that file, and not by what the machine reports.
"""

import time

import pytest
from conftest import MARKER, MIB, digest

PORT = 2


@pytest.fixture
def plugged(aegis):
    """Plugs devices in, and pulls them out again after the test."""
    names = []

    def plug(what, port=PORT, **options):
        if isinstance(what, str):
            names.append(aegis.machine.plug(what, port, **options))
        else:
            names.append(aegis.machine.plug_disk(what, port, **options))
        return names[-1]

    plug.unplug = lambda name: (aegis.machine.unplug(name), names.remove(name))
    yield plug
    for name in names:
        aegis.machine.unplug(name)
    aegis.wait_gone(PORT)


def test_the_service_works(aegis):
    assert aegis.ctl("status").ok
    assert aegis.machine.out("systemctl is-active aegis") == "active"
    defaults = aegis.machine.out("cat /sys/bus/usb/devices/usb*/authorized_default").split()
    assert defaults == ["0", "0"]


def test_a_device_from_before_the_start_is_shown_as_trusted(aegis):
    keyboard = aegis.in_port(1)
    assert keyboard["status"] == "trusted"
    assert aegis.is_on(keyboard)


def test_a_clean_disk_is_scanned_and_waits(aegis, plugged, disk):
    image = disk()
    before = digest(image)
    plugged(image)
    device = aegis.wait(PORT, "waiting")
    assert device["scan"]["outcome"] == "clean"
    assert device["scan"]["bytes_read"] == device["scan"]["bytes_total"] == 64 * MIB
    assert not aegis.is_on(device)
    assert aegis.machine.disks() == []
    assert digest(image) == before


def test_a_marker_beyond_the_first_megabyte_is_found(aegis, plugged, disk):
    offset = 37 * MIB + 12345
    plugged(disk(data={offset: MARKER}))
    device = aegis.wait(PORT, "quarantined")
    assert device["scan"]["outcome"] == "findings"
    found = [(f["rule"], f["offset"]) for f in device["scan"]["findings"]]
    assert found == [("Aegis_Test_Marker", offset)]
    assert not aegis.is_on(device)
    assert aegis.machine.disks() == []
    # It is not approved by accident.
    refused = aegis.ctl(f"approve {device['id']}", check=False)
    assert refused.status == 2 and "quarantine" in refused.err
    assert not aegis.is_on(device)
    assert aegis.ctl(f"approve {device['id']} --accept-risk").ok


def test_nothing_can_write_during_a_scan(aegis, plugged, disk):
    image = disk()
    before = digest(image)
    plugged(image, bps=8 * MIB)
    name = aegis.machine.wait("ls /sys/block | grep ^sd")
    aegis.machine.wait(f"test $(cat /sys/block/{name}/ro) = 1")
    for target in (name, f"{name}1"):
        result = aegis.machine.run(
            f"dd if=/dev/zero of=/dev/{target} bs=4096 count=1 conv=fsync", check=False
        )
        assert not result.ok, target
    result = aegis.machine.run(f"mount -o rw /dev/{name}1 /media && touch /media/x", check=False)
    assert not result.ok
    aegis.machine.run("umount /media", check=False)
    # Desktop programs are told to leave it alone, and accounts cannot open it.
    properties = aegis.machine.out(f"udevadm settle; udevadm info /dev/{name}")
    assert "UDISKS_IGNORE=1" in properties and "SYSTEMD_READY=0" in properties
    owners = aegis.machine.out(f"stat -c '%U %G %a' /dev/{name} /dev/{name}1")
    assert owners.splitlines() == ["root root 400"] * 2
    assert aegis.in_port(PORT)["status"] == "busy"
    aegis.wait(PORT, "waiting")
    assert digest(image) == before


@pytest.mark.parametrize("driver", ["usb-storage", "usb-uas"])
def test_a_disk_approved_for_reading_cannot_be_written(aegis, plugged, disk, driver):
    image = disk()
    before = digest(image)
    plugged(image, driver=driver)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']}")
    device = aegis.wait(PORT, "approved")
    assert device["access"] == "read_only"
    [name] = aegis.machine.disks()
    aegis.machine.run("udevadm settle")
    link = f"/sys/bus/usb/devices/{device['port']}/{device['port']}:1.0/driver"
    used = aegis.machine.out(f"basename $(readlink {link})")
    assert used == {"usb-uas": "uas"}.get(driver, driver)
    # Reading works.
    aegis.machine.run(f"dd if=/dev/{name} of=/dev/null bs=1M count=4 status=none")
    aegis.machine.run(f"mount -o ro,noload /dev/{name}1 /media && ls /media/lost+found && umount /media")
    # Writing does not, in any of these ways.
    zeros = "dd if=/dev/zero bs=4096 count=1 conv=fsync"
    for attempt in (
        f"{zeros} of=/dev/{name}",
        f"{zeros} of=/dev/{name}1 oflag=direct",
        f"mount -o rw /dev/{name}1 /media && touch /media/x",
        f"echo ',,L' | sfdisk --no-reread -f /dev/{name}",
        # Only the protection of the partition is lifted. The one of the disk remains.
        f"blockdev --setrw /dev/{name}1 && {zeros} of=/dev/{name}1",
        # The kernel looks at the disk again.
        f"echo 1 > /sys/block/{name}/device/rescan; blockdev --rereadpt /dev/{name}; "
        f"{zeros} of=/dev/{name}",
    ):
        assert not aegis.machine.run(attempt, check=False).ok, attempt
        aegis.machine.run("umount /media", check=False)
    assert digest(image) == before


def test_a_disk_approved_fully_can_be_written(aegis, plugged, disk):
    image = disk()
    before = digest(image)
    name = plugged(image)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']} --read-write")
    [block] = aegis.machine.disks()
    aegis.machine.run("udevadm settle")
    assert "UDISKS_IGNORE" not in aegis.machine.out(f"udevadm info /dev/{block}")
    aegis.machine.run(f"mount /dev/{block}1 /media && echo written > /media/proof && sync")
    in_use = aegis.ctl(f"eject {device['id']}", check=False)
    assert not in_use.ok and "in use" in in_use.err
    aegis.machine.run("umount /media")
    aegis.ctl(f"eject {device['id']}")
    assert aegis.in_port(PORT)["status"] == "ejected"
    assert aegis.machine.disks() == []
    plugged.unplug(name)
    assert digest(image) != before and b"written\n" in image.read_bytes()


def test_a_keyboard_stays_off_until_it_is_approved(aegis, plugged):
    count = "grep -c 'Name=\"QEMU QEMU USB Keyboard\"' /proc/bus/input/devices"
    before = aegis.machine.out(count)
    plugged("usb-kbd")
    device = aegis.wait(PORT, "waiting")
    time.sleep(3)
    assert not aegis.is_on(device)
    assert aegis.machine.out(count) == before
    assert device["interfaces"] == [{"class": 3, "subclass": 1, "protocol": 1}]
    aegis.ctl(f"approve {device['id']}")
    assert aegis.is_on(device)
    aegis.machine.wait(f"test $({count}) -gt {before}")
    aegis.ctl(f"block {device['id']}")
    assert not aegis.is_on(device)
    assert aegis.machine.out(count) == before


def test_the_next_device_in_the_same_port_is_checked_again(aegis, plugged, disk):
    first = plugged(disk("first.img"))
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']}")
    aegis.ctl(f"eject {device['id']}")
    plugged.unplug(first)
    plugged(disk("second.img", data={5 * MIB: MARKER}))
    other = aegis.wait(PORT, "quarantined")
    assert other["port"] == device["port"] and other["id"] != device["id"]
    assert not aegis.is_on(other)
    # The approval of the first one cannot be used for it.
    assert not aegis.ctl(f"approve {device['id']} --accept-risk", check=False).ok


def test_a_disk_pulled_out_during_the_scan_is_not_clean(aegis, plugged, disk):
    pid = aegis.machine.out("systemctl show -P MainPID aegis")
    name = plugged(disk(), bps=4 * MIB)
    aegis.wait(PORT, "busy")
    aegis.machine.wait("ls /sys/block | grep ^sd")
    time.sleep(1)
    plugged.unplug(name)
    aegis.wait_gone(PORT)
    removed, before = aegis.events(2)
    assert removed["event"] == "device_removed"
    # Either Aegis hears of the removal first, or the scan runs into a read error first.
    if not removed["metadata"]["while_busy"]:
        assert before["event"] == "scan_finished"
        assert before["metadata"]["outcome"] == "failed"
    else:
        assert before["event"] != "scan_finished"
    # Still the same process, and the next disk is scanned.
    assert aegis.machine.out("systemctl show -P MainPID aegis") == pid
    plugged(disk("next.img"))
    assert aegis.wait(PORT, "waiting")["scan"]["outcome"] == "clean"


def test_devices_behind_a_hub_are_checked(aegis, plugged):
    plugged("usb-hub")
    hub = aegis.wait(PORT, "approved")
    assert hub["kind"] == "hub"
    keyboard = aegis.machine.plug("usb-kbd", f"{PORT}.1")
    try:
        device = aegis.wait(f"{PORT}.1", "waiting")
        assert not aegis.is_on(device)
    finally:
        aegis.machine.unplug(keyboard)
        aegis.wait_gone(f"{PORT}.1")


def test_a_controller_added_later_refuses_devices_too(aegis):
    machine = aegis.machine
    with machine.second_controller() as bus:
        keyboard = machine.plug("usb-kbd", 1, bus=bus)
        machine.wait("aegisctl list | grep -A1 WAITING | grep keyboard")
        assert machine.out("cat /sys/bus/usb/devices/3-1/authorized") == "0"
        machine.unplug(keyboard)


def test_a_changed_card_in_a_reader_is_checked_again(aegis, plugged, disk):
    machine = aegis.machine
    reader = plugged(disk("first.img"), removable=True)
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']} --read-write")
    second = disk("second.img", size=80 * MIB, data={5 * MIB: MARKER})
    before = digest(second)
    machine.change_card(reader, second)
    # Even before the daemon reacts, the new card is protected.
    device = aegis.wait(PORT, "quarantined")
    if device["scan"]["outcome"] == "failed":
        # Aegis was fast enough to look while there was no card in the reader.
        assert machine.disks() == []
        aegis.ctl(f"rescan {device['id']}")
        device = aegis.wait(PORT, "quarantined")
    assert device["scan"]["outcome"] == "findings"
    assert device["scan"]["bytes_total"] == 80 * MIB
    assert machine.disks() == []
    assert "disk_changed" in [e["event"] for e in aegis.events(5)]
    assert digest(second) == before


def test_only_the_right_people_may_decide(aegis, plugged):
    machine = aegis.machine
    machine.run("usermod -aG aegis member")
    plugged("usb-kbd")
    device = aegis.wait(PORT, "waiting")
    # Somebody else does not even get to ask.
    for command in ("list", f"approve {device['id']}", "status"):
        refused = aegis.ctl(command, user="stranger", check=False)
        assert refused.status == 2 and "group aegis" in refused.err
    assert not aegis.is_on(device)
    # A member may approve, but not for the future.
    refused = aegis.ctl(f"approve {device['id']} --remember", user="member", check=False)
    assert "only root" in refused.err
    aegis.ctl(f"approve {device['id']}", user="member")
    assert aegis.is_on(device)
    assert aegis.events(1)[0]["actor"].startswith("member (uid ")
    # Nobody gets the keys.
    for secret in ("audit.key", "audit-signing.pem"):
        assert not machine.run(f"cat /var/lib/aegis/{secret}", user="member", check=False).ok


def test_a_remembered_disk_is_scanned_and_approved_again(aegis, plugged, disk):
    image = disk()
    name = plugged(image, serial="REMEMBER-ME")
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']} --remember")
    plugged.unplug(name)
    aegis.wait_gone(PORT)
    name = plugged(image, serial="REMEMBER-ME")
    device = aegis.wait(PORT, "approved")
    assert (device["access"], device["scan"]["outcome"]) == ("read_only", "clean")
    plugged.unplug(name)
    aegis.wait_gone(PORT)
    # The same device with a bad content is not.
    with open(image, "r+b") as f:
        f.seek(20 * MIB)
        f.write(MARKER)
    plugged(image, serial="REMEMBER-ME")
    aegis.wait(PORT, "quarantined")
    [key] = [line.split()[0] for line in aegis.ctl("remembered").out.splitlines()]
    aegis.ctl(f"forget {key}")
    assert aegis.ctl("remembered").out == ""


def test_content_that_changes_after_the_scan_is_noticed(aegis, plugged, disk):
    image = disk()
    plugged(image)
    device = aegis.wait(PORT, "waiting")
    with open(image, "r+b") as f:
        f.write(b"other content")  # at the start, which is always compared
    refused = aegis.ctl(f"approve {device['id']}", check=False)
    assert "other data than during the scan" in refused.err
    assert aegis.in_port(PORT)["status"] == "quarantined"
    assert aegis.machine.disks() == []


def test_a_limit_is_shown(aegis, plugged, disk):
    machine, settings = aegis.machine, "/etc/aegis/aegis.toml"
    machine.run(f"cp {settings} /tmp/settings")
    machine.run(f"printf '[scan]\\nlimit_mib = 16\\n' > {settings} && systemctl restart aegis")
    try:
        plugged(disk(data={40 * MIB: MARKER}))
        device = aegis.wait(PORT, "waiting")
        assert device["scan"]["outcome"] == "partial"
        assert device["scan"]["bytes_read"] == 16 * MIB
        assert "in the part that was read, 16 of 64 MiB" in aegis.ctl("list").out
    finally:
        machine.run(f"cp /tmp/settings {settings} && systemctl restart aegis")


def test_the_audit_log_shows_changes(aegis):
    machine = aegis.machine
    assert aegis.ctl("verify-log").ok
    original = "mkdir -p /tmp/log && cp /var/log/aegis/audit.jsonl* /tmp/log/ && cd /tmp/log"
    public_key = "--public-key /var/lib/aegis/audit-public.pem"
    for change in (
        "sed -i '$d' audit.jsonl",
        "sed -i '1d' audit.jsonl",
        "sed -i '2s/aegis/other/' audit.jsonl",
        "unlink audit.jsonl.head",
        "sed -i 's/\"size\":/\"size\":1/' audit.jsonl.head",
    ):
        machine.run(f"{original} && {change}")
        for key in ("", public_key):
            result = aegis.ctl(f"verify-log /tmp/log/audit.jsonl {key}", check=False)
            assert result.status == 1, (change, result.out)
            assert "PROBLEM" in result.out
    # An auditor without secrets can check a copy.
    machine.run(f"{original} && chmod -R a+rX /tmp/log")
    result = aegis.ctl(f"verify-log /tmp/log/audit.jsonl {public_key}", user="stranger")
    assert "intact" in result.out


def test_a_changed_audit_log_is_reported_and_kept(aegis):
    machine = aegis.machine
    machine.run("systemctl stop aegis && sed -i '$d' /var/log/aegis/audit.jsonl && systemctl start aegis")
    status = aegis.ctl("status", check=False)
    assert status.status == 1 and "failed its verification" in status.out
    assert machine.out("ls /var/log/aegis/audit.*-0.jsonl | wc -l") == "1"
    assert aegis.ctl("verify-log").ok
    machine.run("systemctl restart aegis")
    assert aegis.ctl("status").ok


def test_a_lost_permission_means_off(aegis, plugged, disk):
    plugged(disk())
    device = aegis.wait(PORT, "waiting")
    aegis.ctl(f"approve {device['id']} --read-write")
    # An empty file, as after a full disk, is as good as none.
    aegis.machine.run("truncate -s 0 /run/aegis/grants/*")
    aegis.wait(PORT, "waiting")
    assert aegis.machine.disks() == []
    assert not aegis.is_on(device)
