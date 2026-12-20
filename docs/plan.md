# Delivery plan

Each milestone ends with a reproducible check. Use simulated workers, a fake daemon and a fake Telegram API until the platform smoke tests.

1. **Workspace and persistence.** Create Rust modules for server, agent, protocol, Telegram and snx integration. Turn the [schema](schema.sql) into a migration. Test a fresh database, restart, backup restore, concurrent enrollment and command uniqueness.
2. **Enrollment and presence.** Implement HTTPS enrollment and the [agent session](protocol.md). Test two agents, a reused token, a revoked certificate, a stale socket close and a master restart. Advance a fake clock through 29 and 30 seconds. Expect exactly one unreachable event followed by one recovery.
3. **Read-only monitoring.** Implement the daemon status adapter and owner-only /status and /history. Check sender and chat IDs on callbacks too. Test daemon loss, a tunnel drop, intentional disconnect, Telegram outage and notification retry.
4. **Configuration and CLI.** Add preview, confirmation, revision tracking, password provisioning and rotation. Verify masked input, redacted errors and encrypted backups. Change a global value while one worker is offline and another has an override. Verify immediate delivery, inheritance, rejection, rollback and catch-up.
5. **Explicit control.** Add connect and disconnect with deadlines and results. Test duplicate clicks, expired requests, socket loss during dispatch and an MFA challenge. Verify zero automatic tunnel starts after failure or reboot. Track the unresolved OTP requirement separately.
6. **Packaging and acceptance.** Ship Docker Compose, a systemd unit and a launchd plist. Configure the sole owner privately. Smoke-test enrollment, status, configuration and revocation on both platforms. Keep the existing bot available for rollback and stop its polling before switching the same bot token to the master.

## Platform checks

The local snx-rs checkout at 282e809 documents macOS command mode in docs/quick-start.md and transport limitations in docs/tunnel-types.md. Inspect crates/snxcore/src/platform.rs and server.rs when implementing the adapter. Test the actual socket and peer permissions on each host. Reject kernel transport on macOS. Verify the effect of logging out on the macOS user agent and report lost contact accurately.

## Release criteria

Demonstrate the full sequence with two workers. Start with both connected, stop one agent, observe one unreachable alert, update configuration, bring the agent back and confirm one recovery and the latest revision. Drop a tunnel and confirm it stays down. Verify the owner sees which tunnel still needs a manual reconnect. Record any untested login paths before retiring the old bot.
