# ADR 001 — A single master with outbound worker connections

Implemented baseline · 2026-12-20

## Scope

One operator manages machines sharing a corporate VPN account. The master runs in Docker Compose on a LAN host. One Rust binary hosts Axum, Tokio tasks, the watchdog and Telegram long polling. A local CLI administers the master through a permission-restricted Unix socket. There is no dashboard or Prometheus endpoint.

Use one SQLite database on a persistent local volume. A single process can atomically record state changes and pending notifications. Multiple active masters would require a different ownership model for sessions, timers and bot updates. A master outage leaves existing tunnels running but suspends commands and alerts. Detecting failure of the master itself requires an independent observer.

## Worker lifecycle

1. In a private chat, the owner selects Add machine and supplies a unique name. Issue a single-use token with a ten-minute lifetime. Store only its digest.
2. The agent enrolls over HTTPS, then maintains an outbound mutually authenticated WebSocket. This works without worker ingress and supports immediate configuration delivery. Polling would trade delivery latency for simpler session management.
3. Run a systemd service on Linux and a launchd user agent on macOS. Leave the existing snx-rs command daemon in charge of tunnels. Reconnect the management socket with jittered backoff capped at 60 seconds. Never initiate a VPN connection on startup, configuration change or recovery.
4. Revocation closes the active session, disables its certificate and cancels pending commands. Re-enrollment requires a fresh token. Revoking a worker cannot invalidate a password it already received. Rotate the shared password separately if exposed.

Use separate enrollment and agent TLS listeners. Terminate TLS in the master, optionally behind a TCP passthrough proxy. Expose neither SQLite nor the CLI socket.

## Operator experience

Set the sole owner ID through deployment configuration as a 64-bit integer. Check the sender and private chat on every message and callback. Keep personal identifiers out of source control. Reject stale buttons and duplicate updates.

| Bot action | Result |
| --- | --- |
| /status | Each worker's reachability, VPN status, last report and configuration state |
| /workers | Add, inspect or revoke a machine with confirmation |
| /connect or /disconnect | Select one reachable worker and show progress and final outcome |
| /config | Inspect global settings and overrides, preview affected machines and confirm changes |
| /history | Recent transitions and command results, newest first |

The local CLI prompts without echo for the shared VPN password. Keep the encryption key outside the database in a separately mounted secret. Use an established authenticated encryption library, version keys and test backup recovery. Never include passwords in command arguments, configuration snapshots, chat, logs or event payloads. Compromise of the running master remains a risk for every worker. See [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

**Open requirement.** The operator requested Indeed Key OTP delivery in Telegram. This design covers MFA status only. Telegram confirmation starts snxctl directly on the worker. The master must have the shared password and approve the worker certificate. Interactive factors cannot be completed by the unattended client. The requested code relay remains outside the implementation.

## Configuration semantics

Merge global defaults with each worker's typed overrides. Removing an override restores inheritance. For v1 allow an approved gateway alias, tunnel type and transport. Restrict gateway destinations locally and exclude executable hooks, file paths and certificate verification switches. Validate the entire affected set before committing. A platform mismatch rejects the edit with the worker name and field.

Push each changed effective configuration immediately. Agents validate and atomically replace their managed settings, preserving the previous version on failure. Show desired, installed and active tunnel revisions separately. Apply live changes where supported. For a setting that requires a new tunnel, show “Reconnect required” and leave the session running until the operator acts. Offline agents receive the latest snapshot on return. A rollback publishes a new revision with previous values.

## Watchdog

Defaults are a heartbeat every 10 seconds and an unreachable alert after 30 seconds of silence. Use elapsed time on the master. After a master restart allow a full grace interval. One incident produces one alert and one recovery. Missed heartbeats cannot establish that the machine powered off. If an agent reports a shutdown, label it “Shutdown reported”.

Report unexpected tunnel loss immediately. Suppress the drop alert for a matching intentional disconnect. Track daemon failures separately. When a worker becomes unreachable, mark VPN state unknown and retain its last observation with a timestamp. A connected tunnel alone does not establish corporate service availability.
