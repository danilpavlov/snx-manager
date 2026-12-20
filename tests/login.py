"""Test remote connection initiation against an idle command daemon and a fake snxctl.

Run on a worker with snx-rs in command mode. Only GetStatus reaches the
real daemon. The isolated test master uses loopback, an ephemeral CA and a
synthetic password. Telegram delivery is disabled.
"""
from pathlib import Path
from contextlib import ExitStack
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def wait_for(predicate):
    for _ in range(60):
        if predicate():
            return
        time.sleep(0.2)
    raise RuntimeError("Timed out waiting for the test worker")


def stop(process):
    process.terminate()
    process.wait(timeout=5)


os.umask(0o077)
with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
    root = Path(d)
    worker = root / "worker"
    master = root / "master"
    manager = root / "snx-manager"
    shutil.copy2(sys.argv[1], manager)
    stub = root / "snxctl"
    stub.write_text("""#!/bin/sh
set -eu
test "$#" = 3
test "$1" = --config-file
test "$2" = /dev/stdin
test "$3" = connect
test ! -t 0
grep -qx 'password=dGVzdA==' "$2"
echo started >> calls
echo 'No attached TTY to get user input' >&2
exit 1
""")
    stub.chmod(0o700)
    env = dict(os.environ, SNX_STATE=str(master), PATH="/usr/bin:/bin")

    def cli(*args, state=master, token=""):
        return subprocess.check_output(
            [manager, "--state", state, *args], env=env, text=True, input=token
        ).strip()

    def launch(*args):
        process = subprocess.Popen([manager, *args], env=env, stdin=subprocess.DEVNULL)
        stack.callback(stop, process)

    cli("init", "127.0.0.1")
    (master / "bot.token").write_text("disabled")
    launch("server", "--owner", "10000", "--enroll", "127.0.0.1:9443",
           "--listen", "127.0.0.1:9444")
    wait_for(lambda: (master / "admin.sock").exists())
    with socket.socket(socket.AF_UNIX) as control:
        control.connect(str(master / "admin.sock"))
        control.sendall(json.dumps({"Password": "test"}).encode())
        control.shutdown(socket.SHUT_WR)
        assert b"updated" in control.recv(1024)
    (worker / "gateways").mkdir(parents=True)
    (worker / "gateways/office.conf").write_text("server-name=vpn.invalid\n")
    shutil.copy2(master / "ca.pem", worker)
    token = cli("admin", "add", "lab")
    fingerprint = cli("enroll", "127.0.0.1", state=worker, token=token).split()[-1]
    cli("admin", "approve", "lab", fingerprint)
    launch("--state", worker, "agent")
    wait_for(lambda: "1/1/" in cli("admin", "status"))
    assert "VPN disconnected" in cli("admin", "status"), "Requires idle snx-rs"
    assert not (worker / "calls").exists()
    cli("admin", "connect", "lab")
    wait_for(lambda: "interactive authentication" in cli("admin", "history"))
    assert (worker / "calls").read_text().splitlines() == ["started"]
    assert not (worker / "login.sock").exists()
    assert "snx-manager login" not in cli("admin", "history")
    print("Remote connect started one headless client and reported interactive MFA")
