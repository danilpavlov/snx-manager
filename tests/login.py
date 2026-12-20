"""Exercise the local terminal handoff with a fake snxctl and no network."""
from pathlib import Path
import os
import shutil
import socket
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    manager = root / "snx-manager"
    shutil.copy2(sys.argv[1], manager)
    stub = root / "snxctl"
    stub.write_text("""#!/bin/sh
set -eu
test "$1" = --config-file
test -p "$2"
test "$3" = connect
test "$(cat "$2")" = server-name=vpn.invalid
""")
    stub.chmod(0o700)
    env = dict(os.environ, SNX_STATE=d, PATH="/usr/bin:/bin")
    with socket.socket(socket.AF_UNIX) as server:
        server.settimeout(4)
        server.bind(str(root / "login.sock"))
        server.listen()
        with subprocess.Popen([manager, "login"], env=env) as proc:
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"server-name=vpn.invalid\n")
            assert proc.wait(timeout=12) == 0
    assert not list(root.glob("*.fifo"))
print("Local login passed with a restricted SSH PATH")
