#!/usr/bin/env python3
"""Starts the real desktop app with an imitated daemon, and waits until its page asks for
the devices. That only happens if the window, the built-in pages, the content security
policy and the commands all work together.

Usage: sudo xvfb-run -a aegis-ui/tests/desktop-smoke.py PROGRAM [SCREENSHOT]
"""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

SOCKET = Path("/run/aegis/aegis.sock")
STATUS = {
    "response": "status", "version": "0.2.0", "uptime_secs": 1, "enforcing": True,
    "rules": 7, "audit_entries": 1, "warnings": [],
}
DEVICE = {
    "id": "aaaa1111", "port": "1-1", "devnum": 4, "vendor_id": 1, "product_id": 2,
    "manufacturer": "Maker", "product": "Keyboard", "serial": "", "kind": "other",
    "interfaces": [{"class": 3, "subclass": 1, "protocol": 1}], "status": "waiting",
    "access": None, "reason": "", "scan": None, "connected_at": 0,
}
ANSWERS = {"status": STATUS, "devices": {"response": "devices", "devices": [DEVICE]}}


def main():
    if SOCKET.exists():
        sys.exit(f"{SOCKET} exists. Is the real daemon running?")
    SOCKET.parent.mkdir(exist_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(SOCKET))
    server.listen()
    server.settimeout(60)
    app = subprocess.Popen([sys.argv[1]])
    asked = []
    try:
        # The second round proves that the page could use the first answers.
        while asked.count("devices") < 2 or asked.count("status") < 2:
            connection, _ = server.accept()
            with connection, connection.makefile("rw") as stream:
                request = json.loads(stream.readline())["request"]
                asked.append(request)
                stream.write(json.dumps(ANSWERS[request]) + "\n")
        if len(sys.argv) > 2:
            time.sleep(1)
            subprocess.run(["import", "-window", "root", sys.argv[2]], check=True)
        assert app.poll() is None, "the app has ended"
    finally:
        app.terminate()
        app.wait()
        server.close()
        os.unlink(SOCKET)
    print("The app shows its page and asks the daemon:", asked)


if __name__ == "__main__":
    main()
