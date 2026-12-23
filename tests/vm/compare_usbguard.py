#!/usr/bin/env python3
"""Tries the same things with USBGuard and with Aegis, in the test machine.

The results are in docs/COMPARISON.md. Needs an Ubuntu 24.04 with the image of
tests/vm/build-image.sh and the package of packaging/build-deb.sh, and takes a few minutes.
USBGuard is the package of Ubuntu, with the settings that it comes with.
"""

import subprocess
import tempfile
import time
from pathlib import Path

from conftest import IMAGE, MARKER, MIB, Aegis
from gadget import DISK, KEYBOARD, Gadget, configuration, device_descriptor
from machine import REPO, Machine

PORT = 2


class UsbGuard:
    name = "USBGuard"

    def __init__(self, machine):
        self.machine = machine

    def install(self):
        # The devices that are connected are allowed, as the package does by itself on a PC.
        self.machine.run("mkdir -p /etc/usbguard; dpkg -i /mnt/usbguard/*.deb", timeout=300)
        self.machine.run("usbguard generate-policy > /etc/usbguard/rules.conf; "
                         "chmod 600 /etc/usbguard/rules.conf; systemctl restart usbguard; sleep 2")

    service = "usbguard"

    def settle(self, port):
        self.machine.wait(f"usbguard list-devices --blocked | grep 'via-port \"[0-9]*-{port}\"'")
        return self.machine.out("usbguard list-devices --blocked")

    def allow(self, port):
        self.machine.run(f"usbguard allow-device $(usbguard list-devices --blocked | "
                         f"grep 'via-port \"[0-9]*-{port}\"' | cut -d: -f1)")

    def tamper(self):
        log = "/var/log/usbguard/usbguard-audit.log"
        self.machine.run(f"test -s {log} && sed -i '$d' {log}")
        return "no command to check it"


class AegisHere(Aegis):
    name = "Aegis"
    service = "aegis"

    def install(self):
        self.machine.run("dpkg -i /mnt/aegis.deb", timeout=300)

    def settle(self, port):
        self.wait(port, "waiting", "quarantined")
        return self.ctl("list").out

    def allow(self, port):
        self.ctl(f"approve {self.in_port(port)['id']} --accept-risk")

    def tamper(self):
        self.machine.run("sed -i '$d' /var/log/aegis/audit.jsonl")
        return "noticed" if not self.ctl("verify-log", check=False).ok else "not noticed"


def disk_image(path, data=()):
    with open(path, "wb") as f:
        f.truncate(64 * MIB)
        for offset, content in data:
            f.seek(offset)
            f.write(content)
    return path


def authorized(machine, port):
    return machine.attribute(machine.wait_device(port), "authorized")


def compare(guard, work):
    machine = guard.machine
    guard.install()
    results = {}

    with Gadget(device_descriptor(), [configuration(KEYBOARD)]).plugged(machine, PORT):
        guard.settle(PORT)
        time.sleep(2)
        results["New keyboard"] = "off" if authorized(machine, PORT) == "0" else "ON"
    time.sleep(2)
    with Gadget(device_descriptor(), [configuration(DISK, KEYBOARD)]).plugged(machine, PORT):
        guard.settle(PORT)
        results["Disk that is also a keyboard"] = "off" if authorized(machine, PORT) == "0" else "ON"
    time.sleep(2)

    image = disk_image(work / f"{guard.service}.img", [(20 * MIB, MARKER)])
    start = time.monotonic()
    name = machine.plug_disk(image, PORT)
    shown = guard.settle(PORT)
    results["Time until a 64 MiB disk can be approved"] = f"{time.monotonic() - start:.1f} s"
    results["Known pattern on a disk, shown before the approval"] = (
        "yes" if "Aegis_Test_Marker" in shown else "no")
    guard.allow(PORT)
    block = machine.wait("ls /sys/block | grep ^sd")
    written = machine.run(f"dd if=/dev/zero of=/dev/{block} bs=4096 count=1 conv=fsync", check=False)
    results["Write to a disk after a plain approval"] = "possible" if written.ok else "refused"
    machine.unplug(name)
    time.sleep(2)

    results["Last line of the audit log deleted"] = guard.tamper()

    pid = machine.out(f"systemctl show -P MainPID {guard.service}")
    results["Memory of the service"] = machine.out(
        f"awk '/VmRSS/ {{print int($2 / 1024) \" MiB\"}}' /proc/{pid}/status")
    machine.run(f"systemctl mask --now --runtime {guard.service}", check=False)
    machine.run(f"systemctl kill -s KILL {guard.service}", check=False)
    name = machine.plug("usb-kbd", PORT)
    time.sleep(3)
    results["New keyboard after the service was stopped"] = (
        "off" if authorized(machine, PORT) == "0" else "ON")
    machine.unplug(name)
    return results


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        content = work / "content"
        (content / "usbguard").mkdir(parents=True)
        print(subprocess.run(
            ["apt-get", "download", "usbguard", "libusbguard1", "libprotobuf32t64", "libqb100",
             "libumockdev0", "libpcap0.8t64", "libsodium23", "libstdc++6", "libibverbs1",
             "libnl-3-200", "libnl-route-3-200"],
            cwd=content / "usbguard", check=True, capture_output=True, text=True).stdout)
        [package] = (REPO / "target/debian").glob("aegis_*.deb")
        (content / "aegis.deb").write_bytes(package.read_bytes())
        packages = work / "packages.img"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", content, packages, "100M"], check=True)
        columns = []
        for kind in (UsbGuard, AegisHere):
            (work / kind.service).mkdir()
            machine = Machine(IMAGE, work / kind.service, extra_disk=packages)
            try:
                machine.start()
                machine.run("mount -o ro /dev/vdb /mnt")
                columns.append(compare(kind(machine), work))
            finally:
                machine.stop()
        print("| | USBGuard | Aegis |\n|---|---|---|")
        for row in columns[0]:
            print(f"| {row} | {columns[0][row]} | {columns[1][row]} |")


if __name__ == "__main__":
    main()
