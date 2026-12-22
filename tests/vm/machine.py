"""Runs the test machine in QEMU, and plugs emulated USB devices into it.

Only the Python standard library and QEMU are needed. Without /dev/kvm the machine
is emulated in software, which is slower but behaves the same.
"""

import base64
import contextlib
import dataclasses
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


class GuestError(AssertionError):
    pass


@dataclasses.dataclass
class Result:
    status: int
    out: str
    err: str

    @property
    def ok(self):
        return self.status == 0


class _JsonSocket:
    """The line-based JSON protocol that both QMP and the guest agent speak."""

    def __init__(self, path, timeout):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.buffer = b""
        self.events = []

    def read(self):
        while b"\n" not in self.buffer:
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError("QEMU closed the connection")
            self.buffer += data
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line.lstrip(b"\xff"))

    def call(self, command, **arguments):
        message = {"execute": command}
        if arguments:
            message["arguments"] = {k.replace("_", "-"): v for k, v in arguments.items()}
        self.sock.sendall(json.dumps(message).encode() + b"\n")
        while True:
            reply = self.read()
            if "event" in reply:
                self.events.append(reply)
            elif "error" in reply:
                raise RuntimeError(f"{command}: {reply['error']['desc']}")
            else:
                return reply["return"]


    def pass_fd(self, sock, name):
        """Gives QEMU an open connection."""
        message = json.dumps({"execute": "getfd", "arguments": {"fdname": name}}).encode()
        socket.send_fds(self.sock, [message + b"\n"], [sock.fileno()])
        while "return" not in (reply := self.read()):
            if "error" in reply:
                raise RuntimeError(reply["error"]["desc"])
            self.events.append(reply)


class Machine:
    def __init__(self, image_dir, workdir, extra_disk=None, kernel_args=""):
        self.image_dir = Path(image_dir)
        self.workdir = Path(workdir)
        self.extra_disk = extra_disk
        self.kernel_args = kernel_args
        self.names = 0
        self.prelude = ""
        self.connected = []
        self.overlay = self.workdir / "root.qcow2"
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
             "-b", str(self.image_dir / "root.qcow2"), str(self.overlay)],
            check=True,
        )
        # Socket paths have a limit of about 100 characters.
        self.sockets = tempfile.TemporaryDirectory(prefix="aegis-vm-")

    # Life of the machine

    def start(self, timeout=300):
        qmp = Path(self.sockets.name, "qmp")
        qga = Path(self.sockets.name, "qga")
        for path in (qmp, qga):
            path.unlink(missing_ok=True)
        accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg,thread=multi"
        command = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", "max",
            "-smp", "2", "-m", "2048", "-display", "none", "-nodefaults", "-no-reboot",
            "-kernel", str(self.image_dir / "vmlinuz"),
            "-initrd", str(self.image_dir / "initrd"),
            "-append", f"root=/dev/vda rw console=ttyS0 quiet {self.kernel_args}",
            "-drive", f"file={self.overlay},if=virtio,format=qcow2,cache=unsafe",
            "-serial", f"file:{self.workdir}/console.log",
            "-qmp", f"unix:{qmp},server=on,wait=off",
            "-chardev", f"socket,path={qga},server=on,wait=off,id=qga",
            "-device", "virtio-serial",
            "-device", "virtserialport,chardev=qga,name=org.qemu.guest_agent.0",
            # An empty slot for a USB controller that is added later, as a dock does.
            "-device", "pcie-root-port,id=dock,chassis=1",
            "-device", "qemu-xhci,id=xhci,p2=8,p3=8",
            # One keyboard that is there from the start.
            "-device", "usb-kbd,bus=xhci.0,port=1,id=bootkbd",
        ]
        if self.extra_disk:
            command += ["-drive", f"file={self.extra_disk},if=virtio,format=raw,readonly=on"]
        self.log = open(self.workdir / "qemu.log", "ab")
        self.process = subprocess.Popen(command, stdout=self.log, stderr=self.log)
        deadline = time.monotonic() + timeout
        while not (qmp.exists() and qga.exists()):
            self._alive(deadline)
            time.sleep(0.05)
        self.qmp = _JsonSocket(qmp, 60)
        self.qmp.read()
        self.qmp.call("qmp_capabilities")
        # The agent answers as soon as the machine has started it.
        self.qga = _JsonSocket(qga, timeout)
        self.qga.call("guest-sync", id=1)
        return self

    def _alive(self, deadline):
        if self.process.poll() is not None:
            raise RuntimeError(f"QEMU ended early, see {self.workdir}/qemu.log")
        if time.monotonic() > deadline:
            raise TimeoutError("the machine did not start in time")

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.log.close()

    def reboot(self, **changes):
        """A clean restart, with everything that was plugged in gone."""
        for key, value in changes.items():
            setattr(self, key, value)
        with contextlib.suppress(OSError):  # it may be gone before it answers
            self.run("sync; systemctl --no-block poweroff", check=False)
        try:
            self.process.wait(120)
        except subprocess.TimeoutExpired:
            pass
        self.stop()
        self.connected.clear()
        return self.start()

    # Commands inside the machine

    def run(self, script, check=True, timeout=180, user=None):
        """Runs a shell script as root, or as `user`."""
        command = ["/bin/bash", "-c", self.prelude + script]
        if user:
            command = ["/usr/sbin/runuser", "-u", user, "--"] + command
        pid = self.qga.call("guest-exec", path=command[0], arg=command[1:],
                            capture_output=True)["pid"]
        deadline = time.monotonic() + timeout
        delay = 0.02
        while True:
            state = self.qga.call("guest-exec-status", pid=pid)
            if state["exited"]:
                break
            if time.monotonic() > deadline:
                raise TimeoutError(f"no answer after {timeout} s: {script}")
            time.sleep(delay)
            delay = min(delay * 1.5, 0.5)
        result = Result(
            state.get("exitcode", 255),
            base64.b64decode(state.get("out-data", "")).decode(errors="replace").strip(),
            base64.b64decode(state.get("err-data", "")).decode(errors="replace").strip(),
        )
        if check and not result.ok:
            raise GuestError(f"exit status {result.status}: {script}\n{result.out}\n{result.err}")
        return result

    def out(self, script, **options):
        return self.run(script, **options).out

    def wait(self, script, timeout=60, what=None):
        """Waits until a script succeeds, and returns its output."""
        deadline = time.monotonic() + timeout
        while True:
            result = self.run(script, check=False)
            if result.ok:
                return result.out
            if time.monotonic() > deadline:
                raise GuestError(f"never happened: {what or script}\n{result.out}\n{result.err}")
            time.sleep(0.2)

    def python(self, code, *arguments, **options):
        return self.run("python3 -c " + " ".join(map(shlex.quote, (code, *arguments))), **options)

    def write_file(self, path, text, mode="0644"):
        data = base64.b64encode(text.encode()).decode()
        self.run(f"echo {data} | base64 -d > {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}")

    # Devices

    def _name(self, kind):
        self.names += 1
        return f"{kind}{self.names}"

    def plug(self, driver, port, bus="xhci.0", **options):
        name = self._name("dev")
        self.qmp.call("device_add", driver=driver, id=name, bus=bus, port=str(port), **options)
        self.connected.append(name)
        return name

    def plug_disk(self, image, port, driver="usb-storage", bus="xhci.0", bps=None, **options):
        """A USB disk. `bps` slows it down, to make time for something during a scan."""
        node = self._name("disk")
        self.qmp.call("blockdev-add", node_name=node, driver="raw",
                      file={"driver": "file", "filename": str(image)})
        drive = node
        if bps:
            group = self._name("limit")
            self.qmp.call("object-add", qom_type="throttle-group", id=group,
                          limits={"bps-total": bps})
            drive = self._name("slow")
            self.qmp.call("blockdev-add", node_name=drive, driver="throttle",
                          throttle_group=group, file=node)
        if driver == "usb-uas":
            name = self.plug("usb-uas", port, bus=bus)
            self.qmp.call("device_add", driver="scsi-hd", id=self._name("lun"),
                          bus=f"{name}.0", drive=drive, **options)
            # Only now does the machine see it, together with its disk.
            self.qmp.call("qom-set", path=f"/machine/peripheral/{name}", property="attached", value=True)
            return name
        return self.plug(driver, port, bus=bus, drive=drive, **options)

    def change_card(self, name, image):
        """Puts another card into a reader that was plugged in with `removable=True`."""
        node = self._name("disk")
        self.qmp.call("blockdev-add", node_name=node, driver="raw",
                      file={"driver": "file", "filename": str(image)})
        medium = f"/machine/peripheral/{name}/{name}.0/legacy[0]"
        self.qmp.call("blockdev-open-tray", id=medium, force=True)
        self.qmp.call("blockdev-remove-medium", id=medium)
        time.sleep(3)  # as long as a person needs, and longer than Linux looks away
        self.qmp.call("blockdev-insert-medium", id=medium, node_name=node)
        self.qmp.call("blockdev-close-tray", id=medium)

    def unplug(self, name):
        """Pulls a device out, and waits until QEMU has let go of it."""
        self.qmp.events.clear()
        self.qmp.call("device_del", id=name)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            self.qmp.call("query-status")
            if any(e["event"] == "DEVICE_DELETED" and e["data"].get("device") == name
                   for e in self.qmp.events):
                if name in self.connected:
                    self.connected.remove(name)
                return
            time.sleep(0.05)
        raise TimeoutError(f"{name} was not removed")

    @contextlib.contextmanager
    def second_controller(self):
        """Adds a USB controller while the machine runs. Works once for each start."""
        count = "test $(ls -d /sys/bus/usb/devices/usb* | wc -l) = "
        self.qmp.call("device_add", driver="qemu-xhci", id="second", bus="dock")
        self.wait(count + "4")
        yield "second.0"
        self.qmp.call("device_del", id="second")
        self.wait(count + "2")

    def sysfs(self, port):
        """The sysfs name of the device in a port of the built-in controller, or None.

        USB 2 and USB 3 ports of one controller are separate buses in Linux.
        """
        found = self.out(
            "for d in /sys/bus/usb/devices/*-*; do case $d in *:*) ;; *) "
            "[ -e $d/devnum ] && basename $d;; esac; done"
        ).split()
        matches = [name for name in found if re.fullmatch(rf"\d+-{re.escape(str(port))}", name)]
        return matches[0] if matches else None

    def wait_device(self, port, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if name := self.sysfs(port):
                return name
            time.sleep(0.1)
        raise TimeoutError(f"nothing appeared in port {port}")

    def attribute(self, device, name):
        return self.out(f"cat /sys/bus/usb/devices/{device}/{name}", check=False)

    def disks(self):
        """Names of the block devices that belong to USB devices."""
        return self.out(
            "for d in /sys/block/*; do case $(readlink -f $d) in */usb*) basename $d;; esac; done"
        ).split()
