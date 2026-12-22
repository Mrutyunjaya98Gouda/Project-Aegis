"""USB devices that are written in Python, for tests that no emulated device of QEMU covers.

QEMU can take a device from the network (`usb-redir`). This is the other end of that
connection. It speaks the usbredir protocol, with only the optional parts that QEMU insists
on: https://www.spice-space.org/usbredir.html
"""

import contextlib
import socket
import struct
import threading

HELLO, DEVICE_CONNECT, RESET, INTERFACE_INFO, EP_INFO = 0, 1, 3, 4, 5
SET_CONFIGURATION, GET_CONFIGURATION, CONFIGURATION_STATUS = 6, 7, 8
SET_ALT_SETTING, GET_ALT_SETTING, ALT_SETTING_STATUS = 9, 10, 11
START_INTERRUPT, STOP_INTERRUPT, INTERRUPT_STATUS = 15, 16, 17
CONTROL = 100
SUCCESS, STALL = 0, 4
# Optional parts: packet sizes in EP_INFO, packet numbers of 64 bits, long bulk packets.
CAPABILITIES = 1 << 4 | 1 << 5 | 1 << 6
GET_DESCRIPTOR = 6

KEYBOARD, DISK = (3, 1, 1), (8, 6, 0x50)


# A keyboard with one key, as described in the HID specification.
HID_REPORT = bytes.fromhex("05010906a10105071904290415002501750895018102c0")


def device_descriptor(vendor=0x1209, product=1, configurations=1):
    return struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 64, vendor, product, 0x0100,
                       1, 2, 3, configurations)


def interface_descriptor(number, function):
    """An interface with one interrupt or two bulk endpoints."""
    if function[0] == 8:
        endpoints = [(0x81 + number, 2, 64, 0), (0x01 + number, 2, 64, 0)]
    else:
        endpoints = [(0x81 + number, 3, 8, 10)]
    raw = struct.pack("<9B", 9, 4, number, 0, len(endpoints), *function, 0)
    if function[0] == 3:
        raw += struct.pack("<BBHBBBH", 9, 0x21, 0x0111, 0, 1, 0x22, len(HID_REPORT))
    return raw + b"".join(struct.pack("<BBBBHB", 7, 5, *endpoint) for endpoint in endpoints)


def configuration(*functions, extra=b""):
    body = b"".join(interface_descriptor(n, f) for n, f in enumerate(functions)) + extra
    return struct.pack("<BBHBBBBB", 9, 2, 9 + len(body), len(functions), 1, 0, 0x80, 50) + body


class Gadget:
    """`strings` are the manufacturer, the product and the serial number."""

    def __init__(self, device, configurations, strings=("Maker", "Gadget", "1")):
        self.device = device
        self.configurations = configurations
        self.strings = strings
        self.asked = []
        self.socket = None

    def descriptor(self, kind, index):
        if kind == 1:
            return self.device
        if kind == 2 and index < len(self.configurations):
            return self.configurations[index]
        if kind == 3 and index <= len(self.strings):
            text = struct.pack("<H", 0x0409) if index == 0 else (
                self.strings[index - 1].encode("utf-16-le")[:252])
            return bytes([len(text) + 2, 3]) + text
        if kind == 0x22:
            return HID_REPORT
        return None

    # The connection

    def _send(self, kind, body, number=0):
        header = "<III" if kind == HELLO else "<IIQ"
        self.socket.sendall(struct.pack(header, kind, len(body), number) + body)

    def _read(self, count):
        data = b""
        while len(data) < count:
            part = self.socket.recv(count - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def _connect(self):
        self._send(HELLO, b"aegis test".ljust(64, b"\0") + struct.pack("<I", CAPABILITIES))
        functions, endpoints = [], {0x00: 0, 0x10: 0}
        raw, at = self.configurations[0], 0
        while at + 2 <= len(raw) and raw[at] >= 2:
            if raw[at + 1] == 4 and raw[at] >= 9:
                functions.append(raw[at + 5:at + 8])
            if raw[at + 1] == 5 and raw[at] >= 7:
                address = raw[at + 2]
                endpoints[(address & 15) | (address >> 3 & 16)] = raw[at + 3] & 3
            at += raw[at]
        columns = [bytes(f[i] for f in functions).ljust(32, b"\0") for i in range(3)]
        numbers = bytes(range(len(functions))).ljust(32, b"\0")
        self._send(INTERFACE_INFO, struct.pack("<I", len(functions)) + numbers + b"".join(columns))
        types = bytes(endpoints.get(i, 255) for i in range(32))
        self._send(EP_INFO, types + bytes([10] * 32) + bytes(32)
                   + struct.pack("<H", 64) * 32)
        self._send(DEVICE_CONNECT, struct.pack("<BBBBHH", 1, 0, 0, 0, *struct.unpack_from(
            "<HH", self.device, 8)))

    def _serve(self):
        with contextlib.suppress(EOFError, OSError):
            self._connect()
            _, length, _ = struct.unpack("<III", self._read(12))
            self._read(length)  # the HELLO of QEMU
            while True:
                kind, length, number = struct.unpack("<IIQ", self._read(16))
                self._answer(kind, number, self._read(length))

    def _answer(self, kind, number, body):
        if kind == SET_CONFIGURATION:
            self._send(CONFIGURATION_STATUS, bytes([SUCCESS, body[0]]), number)
        elif kind == GET_CONFIGURATION:
            self._send(CONFIGURATION_STATUS, bytes([SUCCESS, 1]), number)
        elif kind == SET_ALT_SETTING:
            self._send(ALT_SETTING_STATUS, bytes([SUCCESS, body[0], body[1]]), number)
        elif kind == GET_ALT_SETTING:
            self._send(ALT_SETTING_STATUS, bytes([SUCCESS, body[0], 0]), number)
        elif kind in (START_INTERRUPT, STOP_INTERRUPT):
            self._send(INTERRUPT_STATUS, bytes([SUCCESS, body[0]]), number)
        elif kind == CONTROL:
            endpoint, request, request_type, _, value, index, length = struct.unpack_from(
                "<BBBBHHH", body)
            status, data = SUCCESS, b""
            if request_type & 0x80:
                found = None
                if request == GET_DESCRIPTOR and not request_type & 0x60:
                    self.asked.append(value >> 8)
                    found = self.descriptor(value >> 8, value & 255)
                status, data = (STALL, b"") if found is None else (SUCCESS, found[:length])
                length = len(data)
            self._send(CONTROL, struct.pack("<BBBBHHH", endpoint, request, request_type, status,
                                            value, index, length) + data, number)

    @contextlib.contextmanager
    def plugged(self, machine, port, bus="xhci.0"):
        ours, theirs = socket.socketpair()
        self.socket = ours
        name = machine._name("gadget")
        with ours, theirs:
            machine.qmp.pass_fd(theirs, name)
            machine.qmp.call("chardev-add", id=name, backend={"type": "socket", "data": {
                "addr": {"type": "fd", "data": {"str": name}}, "server": False}})
            thread = threading.Thread(target=self._serve, daemon=True)
            thread.start()
            machine.qmp.call("device_add", driver="usb-redir", id=name, chardev=name, bus=bus,
                             port=str(port))
            try:
                yield self
            finally:
                machine.unplug(name)
                ours.shutdown(socket.SHUT_RDWR)
                thread.join(10)
