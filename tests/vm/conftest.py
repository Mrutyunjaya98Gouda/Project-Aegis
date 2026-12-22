import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from machine import REPO, GuestError, Machine  # noqa: E402

MIB = 1 << 20
MARKER = b"AEGIS-HARMLESS-TEST-MARKER-5f1c0d2e"
IMAGE = Path(os.environ.get("AEGIS_VM_IMAGE", REPO / "target/vm" / os.environ.get("SUITE", "noble")))


@pytest.fixture(scope="session")
def packages(tmp_path_factory):
    """A disk with the package, and with the same one under a higher version number."""
    built = sorted((REPO / "target/debian").glob("aegis_*.deb"))
    if not built:
        pytest.exit("build the package first: packaging/build-deb.sh")
    work = tmp_path_factory.mktemp("packages")
    content, unpacked, image = work / "content", work / "unpacked", work / "packages.img"
    content.mkdir()
    (content / "aegis.deb").write_bytes(built[-1].read_bytes())
    subprocess.run(["dpkg-deb", "-R", built[-1], unpacked], check=True)
    control = unpacked / "DEBIAN/control"
    lines = control.read_text().splitlines()
    lines = ["Version: 99.0" if line.startswith("Version:") else line for line in lines]
    control.write_text("\n".join(lines) + "\n")
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "-Zgzip", "-z1", "-b", unpacked, content / "newer.deb"],
        check=True, stdout=subprocess.DEVNULL,
    )
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", content, image, "100M"], check=True)
    return image


@pytest.fixture(scope="module")
def plain(tmp_path_factory, packages):
    """The machine without Aegis."""
    machine = Machine(IMAGE, tmp_path_factory.mktemp("vm"), extra_disk=packages)
    try:
        machine.start()
        if COVERAGE:
            prepare_coverage(machine)
        yield machine
        if COVERAGE:
            collect_coverage(machine)
    finally:
        machine.stop()


# A directory for the coverage of programs that were built for that, see tests/coverage.sh.
COVERAGE = os.environ.get("AEGIS_COVERAGE")
PROFILES = "/var/lib/aegis-coverage"


def prepare_coverage(machine):
    machine.run(f"mkdir -m 1777 {PROFILES}; mkdir -p /etc/systemd/system/aegis.service.d")
    machine.write_file(
        "/etc/systemd/system/aegis.service.d/coverage.conf",
        f"[Service]\nEnvironment=LLVM_PROFILE_FILE={PROFILES}/%%4m.profraw\n"
        f"ReadWritePaths={PROFILES}\n",
    )
    machine.prelude = f"export LLVM_PROFILE_FILE={PROFILES}/%4m.profraw\n"


def collect_coverage(machine):
    machine.run("systemctl stop aegis", check=False)
    profiles = machine.out(f"tar -C {PROFILES} -cz . | base64 -w0")
    target = Path(COVERAGE, f"{machine.workdir.name}-{os.getpid()}")
    target.mkdir(parents=True)
    subprocess.run(["tar", "-xz", "-C", target], input=base64.b64decode(profiles), check=True)


@pytest.fixture(scope="module")
def aegis(plain):
    """The machine with Aegis installed."""
    aegis = Aegis(plain)
    aegis.install()
    return aegis


@pytest.fixture
def disk(tmp_path):
    """Makes disk images: with a partition table, a file system, and data at some offsets."""

    def make(name="disk.img", size=64 * MIB, data=None):
        path = tmp_path / name
        with open(path, "wb") as f:
            f.truncate(size)
        subprocess.run(["sfdisk", "-q", path], input=b"2048,,L\n", check=True)
        subprocess.run(
            ["mke2fs", "-q", "-t", "ext4", "-E", f"offset={MIB}", path, f"{size // 1024 - 2048}k"],
            check=True, stderr=subprocess.DEVNULL,
        )
        with open(path, "r+b") as f:
            for offset, content in (data or {}).items():
                f.seek(offset)
                f.write(content)
        return path

    return make


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Aegis:
    """What the tests do with the installed program."""

    def __init__(self, machine):
        self.machine = machine

    def install(self, package="aegis.deb"):
        self.machine.run("mountpoint -q /mnt || mount -o ro /dev/vdb /mnt")
        return self.machine.run(f"dpkg -i /mnt/{package}", timeout=300)

    def ctl(self, command, check=True, user=None, **options):
        return self.machine.run(f"aegisctl {command}", check=check, user=user, **options)

    def devices(self):
        return json.loads(self.ctl("list --json").out)

    def in_port(self, port):
        """The device in a port of the first controller, whether that is USB 2 or 3."""
        for device in self.devices():
            if device["port"].split("-", 1)[1] == str(port):
                return device
        return None

    def wait(self, port, *statuses, timeout=90):
        deadline = time.monotonic() + timeout
        device, settled = None, 0
        while time.monotonic() < deadline and settled < 10:
            device = self.in_port(port)
            if device and device["status"] in statuses:
                return device
            # Only a busy device changes by itself. Do not wait long for any other.
            settled = settled + 1 if device and device["status"] != "busy" else 0
            time.sleep(0.3)
        journal = self.machine.out("journalctl -u aegis -n 20 --no-pager -o cat")
        raise GuestError(f"port {port} never was {statuses}, but {device}\n{journal}")

    def wait_gone(self, port):
        deadline = time.monotonic() + 30
        while self.in_port(port):
            assert time.monotonic() < deadline, f"the device in port {port} is still listed"
            time.sleep(0.2)

    def is_on(self, device):
        return self.machine.attribute(device["port"], "authorized") == "1"

    def events(self, count=30):
        lines = self.ctl(f"log --json -n {count}").out.splitlines()
        return [json.loads(line) for line in lines]
