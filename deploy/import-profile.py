"""Import selected non-secret fields from an existing local VPN profile."""
from pathlib import Path
import os
import shlex
import sys

fields = {
    "VPN_SERVER": "server-name",
    "VPN_LOGIN_TYPE": "login-type",
    "VPN_USER": "user-name",
    "VPN_IGNORE_ROUTES": "ignore-routes",
    "VPN_SEARCH_DOMAINS": "search-domains",
}
os.umask(0o077)
out = Path.home() / ".config/snx-manager/gateways/office.conf"
out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
data = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    name, sep, value = line.partition("=")
    if sep and (name in fields or name in fields.values()):
        words = shlex.split(value, comments=True)
        if words:
            data[fields.get(name, name)] = words[0]
if not data.get("server-name"):
    sys.exit("Missing gateway")
with out.open("x") as f:
    for name, value in data.items():
        f.write(f"{name}={value}\n")
print("Local gateway profile installed")
