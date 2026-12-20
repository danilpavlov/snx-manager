# snx-manager

One Rust executable runs a VPN fleet manager, a Telegram bot, and Linux or macOS agents. Each worker uses the existing snx-rs command daemon. The master has a local administration socket and two TLS listeners. Agents open outbound connections and keep reporting even when their VPN is down.

## Build and test

Use Rust 1.96 or later, a C compiler and OpenSSL 3 CLI. Build on each target architecture.

```sh
cargo build --locked --release
cargo test --locked
bash tests/smoke.sh target/release/snx-manager
```

The smoke test needs free loopback ports 9443 and 9444. It uses a temporary CA, local database and disabled Telegram transport. It never requests a VPN connection. On a worker with an idle snx-rs daemon, run `python3 tests/login.py target/release/snx-manager` to verify the command path using a substitute snxctl and synthetic credentials.

## Master on a Linux LAN

Run from the checkout on the master. Replace the sample address and numeric ID with your own. Keep the deployment directory outside version control.

```bash
umask 077
D="$HOME/.local/share/snx-manager/master"
mkdir -p "$D/state" "$D/secrets"
cp deploy/{Dockerfile,.dockerignore,compose.yaml} target/release/snx-manager "$D/"
cd "$D"
ip=192.168.1.10
./snx-manager --state state init "$ip"
mv state/vault.key secrets/
printf 'SNX_BIND=%s\nSNX_OWNER=%s\nSNX_UID=%s\nSNX_GID=%s\n' "$ip" 123456789 "$(id -u)" "$(id -g)" > .env
read -rsp 'Bot token: ' token
printf '%s' "$token" > secrets/bot.token
unset token
docker compose up -d --build
./snx-manager --state state admin status
./snx-manager --state state password
```

Send /start to your bot privately. Use one polling process for a given bot. The password command prompts twice and replaces the shared password. Set it once before using /connect. An empty vault causes the master to reject a connection request immediately. The vault key lives outside SQLite. Back up the key separately from the database, and protect the private CA. Stop the master before copying its entire state directory including SQLite WAL files. Restore with the same keys, owner and file permissions.

## Enroll a worker

1. Install the matching snx-rs and snxctl. Use the vendor command service on Linux or the macOS package LaunchDaemon. The optional snx-command.service is only for a Linux host already configured to run that exact snx-rs binary with noninteractive sudo. Never run two command daemons.
2. Install snx-manager at ~/.local/bin/snx-manager and put that directory on PATH. Create ~/.config/snx-manager and its gateways directory with mode 0700. Transfer the master's public state/ca.pem to ~/.config/snx-manager/ca.pem over a trusted channel.
3. Put your local server-name, login-type and user-name in ~/.config/snx-manager/gateways/office.conf. The helper below imports a limited set of fields and refuses to overwrite a profile. Server certificate verification stays enabled. Supply a trusted CA if your VPN requires one.
4. Issue /add NAME or use the master's admin add NAME command. On the worker run snx-manager enroll LAN_IP and enter the returned token within ten minutes. Compare the printed SHA-256 fingerprint on the worker before running the master's admin approve NAME FINGERPRINT command. This separate step gates password delivery.
5. Start the agent. Check /status for a current heartbeat, VPN state and matching installed and desired revisions.

```sh
install -Dm755 target/release/snx-manager ~/.local/bin/snx-manager
mkdir -p -m 700 ~/.config/snx-manager
python3 deploy/import-profile.py ~/.config/snx-rs/snx-rs.conf
# After transferring ca.pem and enrolling, on Linux
install -Dm644 deploy/snx-manager.service ~/.config/systemd/user/snx-manager.service
systemctl --user daemon-reload
systemctl --user enable --now snx-manager
```

Use a user manager with lingering enabled for unattended Linux workers. On macOS, install the binary with mkdir and cp, then load the launch agent in the logged-in user session.

```sh
mkdir -p ~/Library/LaunchAgents
p="$HOME/Library/LaunchAgents/com.github.snx-manager.plist"
sed "s|HOME_DIRECTORY|$HOME|g" deploy/com.github.snx-manager.plist > "$p"
launchctl bootstrap "gui/$(id -u)" "$p"
```

## Operating the fleet

| Private bot command | Behavior |
| --- | --- |
| /status or /workers | Worker and daemon health, installed settings and action buttons |
| /history | Twenty recent events |
| /add laptop | Issue an enrollment token. Repeat after expiration if never consumed |
| /revoke laptop | Invalidate the certificate and cancel outstanding requests |
| /config | Inspect effective settings and overrides |
| /config all tunnel ipsec | Preview a fleet change and confirm within 60 seconds |
| /config laptop transport udp | Override a setting on one worker |
| /config laptop transport inherit | Remove the override |
| /connect laptop | Confirm in Telegram to start snxctl directly on the worker |
| /disconnect laptop | Disconnect through the local daemon after confirmation |

The same actions are available with snx-manager --state state admin on the master. Local commands take effect without Telegram confirmation. The worker starts snxctl with the selected profile and the shared password on an anonymous pipe. No worker shell or SSH session is required. The bot reports success only after the daemon reports a connected tunnel. The 120-second limit bounds the connection attempt. Interactive prompts, including typed OTP challenges, cannot complete unattended. Use a corporate authentication profile that supports unattended or out-of-band approval. Telegram receives status and fixed error messages only.

Supported settings are gateway (a local profile alias), tunnel (ssl or ipsec) and transport (auto, udp, tcpt, or Linux kernel). Changes are sent immediately. Active tunnels keep their existing settings until manually reconnected. An unreachable worker catches up on return. A management reconnect never triggers a VPN connection. Missing heartbeats for 30 seconds produce one alert and recovery produces one more. The master cannot alert about its own outage.

## Limits

Use a fixed IPv4 address. This deployment assumes a trusted LAN and a single operator. Keep both ports private. Certificates expire after one year. Plan replacement before expiry using a fresh worker identity and an updated server certificate. The first release has no automated certificate renewal. The bot can report a tunnel state without proving corporate applications are reachable. A successful management smoke test cannot establish VPN login success.

See the [architecture](docs/architecture.md), [protocol](docs/protocol.md), [SQLite migration](docs/schema.sql) and [acceptance plan](docs/plan.md).
