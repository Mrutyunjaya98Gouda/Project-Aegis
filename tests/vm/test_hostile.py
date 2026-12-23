"""Devices that lie, change or are broken."""

import json
import time

from gadget import DISK, KEYBOARD, Gadget, configuration, device_descriptor

PORT = 3


def test_a_well_behaved_gadget_can_be_approved(aegis):
    """Shows that the gadget works, so that the refusals below have the right cause."""
    with Gadget(device_descriptor(), [configuration(KEYBOARD)]).plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "waiting")
        assert (device["manufacturer"], device["product"]) == ("Maker", "Gadget")
        aegis.ctl(f"approve {device['id']}")
        assert aegis.is_on(aegis.wait(PORT, "approved"))
        aegis.machine.wait(f"test -e /sys/bus/usb/devices/{device['port']}:1.0/*/input")
    aegis.wait_gone(PORT)


def test_a_disk_that_is_also_a_keyboard_is_quarantined(aegis):
    with Gadget(device_descriptor(), [configuration(DISK, KEYBOARD)]).plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "quarantined")
        assert device["kind"] == "disguised"
        assert not aegis.is_on(device)
        # Not even its disk is looked at, because that would need the device to be on.
        assert device["scan"] is None
        assert aegis.ctl(f"approve {device['id']}", check=False).status == 2
    aegis.wait_gone(PORT)


def test_a_keyboard_in_a_second_configuration_is_seen(aegis):
    gadget = Gadget(device_descriptor(configurations=2),
                    [configuration(DISK), configuration(KEYBOARD)])
    with gadget.plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "quarantined")
        assert device["kind"] == "disguised"
        assert not aegis.is_on(device)
    aegis.wait_gone(PORT)


def test_broken_descriptors_are_quarantined(aegis):
    """The kernel accepts these, but skips a part of them."""
    broken = configuration(KEYBOARD, extra=b"\x00\x04\x01\x00\x00\x03\x01\x01\x00")
    with Gadget(device_descriptor(), [broken]).plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "quarantined")
        assert device["kind"] == "malformed"
        assert not aegis.is_on(device)
        assert aegis.ctl("status").ok
    aegis.wait_gone(PORT)


def test_a_device_that_changes_before_the_approval_is_refused(aegis):
    printer = (7, 1, 2)
    gadget = Gadget(device_descriptor(), [configuration(printer)])
    with gadget.plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "waiting")
        # What the person sees is a printer. Now it becomes a keyboard.
        gadget.configurations = [configuration(KEYBOARD)]
        assert not aegis.ctl(f"approve {device['id']}", check=False).ok
        device = aegis.wait(PORT, "quarantined")
        assert not aegis.is_on(device)
    aegis.wait_gone(PORT)


def test_a_name_cannot_control_the_terminal(aegis):
    strings = ("\x1b]0;owned\x07\x1b[2J", "Disk\r\n\u202egnp.exe\u0000\x9b31m", "\n\nAPPROVED")
    gadget = Gadget(device_descriptor(), [configuration(KEYBOARD)], strings)
    with gadget.plugged(aegis.machine, PORT):
        aegis.wait(PORT, "waiting")
        shown = aegis.ctl("list").out + aegis.ctl("log -n 5").out
        journal = aegis.machine.out("journalctl -u aegis -n 20 -o cat --no-pager")
        for text in (shown, journal):
            assert not {c for c in text if c != "\n" and not c.isprintable()}, repr(text)
        assert not any(line.startswith("APPROVED") for line in shown.splitlines())
    aegis.wait_gone(PORT)


def test_a_hundred_quick_connections_do_not_stop_the_protection(aegis):
    gadget = Gadget(device_descriptor(), [configuration(KEYBOARD)])
    for _ in range(100):
        with gadget.plugged(aegis.machine, PORT):
            time.sleep(0.05)
    # Linux waits 2 seconds for a port to become quiet, and otherwise ignores what is in it
    # until it is plugged in again: "connect-debounce failed".
    time.sleep(3)
    with gadget.plugged(aegis.machine, PORT):
        device = aegis.wait(PORT, "waiting")
        assert not aegis.is_on(device)
        assert aegis.ctl("status").ok
        assert len(json.loads(aegis.ctl("list --json").out)) == 2
        assert aegis.machine.out("systemctl show aegis -P NRestarts") == "0"
    aegis.wait_gone(PORT)
