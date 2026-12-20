# Worker protocol v1

The implementation in src/wire.rs defines the JSON format. All deadlines use UTC Unix seconds. Bind worker identity to the authenticated connection.

## Enrollment

POST /v1/enroll over HTTPS on 9443 with the single-use token as a bearer credential and a JSON object with a PEM csr field. The worker validates the master's private CA and keeps its key local. The master verifies the CSR, supplies a registered name, signs a client certificate and atomically consumes the token while storing the certificate fingerprint. A successful response contains worker and cert. Invalid, expired and reused tokens receive 403. If a response is lost after issuance, revoke the identity and issue a new name.

## Sessions

Upgrade GET /v1/agent over mutual TLS on 9444. Match the certificate to an enrolled and unrevoked worker. A replacement session supersedes the earlier one. Use UTF-8 JSON text messages up to 64 KiB with v, type, UUID id, nullable reply_to and a body for data-bearing frames.

```json
{"v":1,"type":"snapshot","id":"a12cf1de-700e-4e16-9ad9-3c968250af20","body":{"revision":8,"settings":{"gateway":"office","tunnel":"ipsec","transport":"auto"}}}
```

| Frame | Sender | Semantics |
| --- | --- | --- |
| hello | Agent | os, version and headless capability within ten seconds |
| welcome | Master | heartbeat_seconds and timeout_seconds |
| snapshot | Master | Full revision and settings at every handshake, edit and mismatch |
| status | Agent | vpn, installed, active and rejected every ten seconds and on transitions. A non-null rejected revision signals a failed installation |
| command | Master | action, expires_at, required_revision and password for connect. Only approved workers advertising headless support receive connect requests |
| result | Agent | reply_to names the command. phase is accepted, succeeded, failed or expired. Failures may include a fixed reason code |
| shutdown | Agent | Best-effort notification before exit |

## Ordering and recovery

- Install configuration by atomic replacement. Ignore older snapshots. Preserve the last working revision after a rejection. Use null for unknown revisions.
- Allow one pending or accepted command per worker. Reject offline dispatch, stale connects and expired commands. Record intent before dispatch and never replay a connect automatically. Pending commands become unknown on master restart.
- Observe local daemon state every two seconds. A missing daemon yields unknown VPN state. Correlate deliberate disconnects before generating drop alerts.
- Insert transitions and queued alerts in one transaction. Retry notifications in order with bounded backoff. A crash after Telegram accepts a message but before local acknowledgment can produce a duplicate.
