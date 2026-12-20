-- SQLite schema. Enable foreign keys on every connection.
-- Times are UTC Unix seconds. Validate typed JSON in Rust before writing.
PRAGMA foreign_keys = ON;

CREATE TABLE workers (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT UNIQUE NOT NULL,
    cert_fingerprint BLOB UNIQUE,
    approved INTEGER NOT NULL DEFAULT 0,
    pending_login INTEGER NOT NULL DEFAULT 0,
    platform TEXT CHECK (platform IN ('linux','macos')),
    revoked_at INTEGER,
    last_seen INTEGER,
    reachability TEXT NOT NULL DEFAULT 'pending'
        CHECK (reachability IN ('pending','online','unreachable','shutdown')),
    last_vpn TEXT NOT NULL DEFAULT 'unknown',
    daemon TEXT,
    overrides TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(overrides)),
    desired_revision INTEGER,
    installed_revision INTEGER,
    active_revision INTEGER,
    config_error TEXT,
    FOREIGN KEY (id, desired_revision) REFERENCES snapshots(worker_id, revision)
);

CREATE TABLE enrollment (
    digest BLOB PRIMARY KEY NOT NULL,
    worker_id TEXT NOT NULL UNIQUE REFERENCES workers(id),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE TABLE profiles (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    defaults_json TEXT NOT NULL CHECK (json_valid(defaults_json)),
    created_at INTEGER NOT NULL
);

-- Each confirmed edit, including an override edit, creates a profile revision.
CREATE TABLE snapshots (
    worker_id TEXT NOT NULL REFERENCES workers(id),
    revision INTEGER NOT NULL REFERENCES profiles(revision),
    settings_json TEXT NOT NULL CHECK (json_valid(settings_json)),
    PRIMARY KEY (worker_id, revision)
);

CREATE TABLE vault (
    account TEXT PRIMARY KEY NOT NULL,
    key_version INTEGER NOT NULL,
    sealed_value BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE commands (
    id TEXT PRIMARY KEY NOT NULL,
    update_id INTEGER UNIQUE NOT NULL,
    worker_id TEXT NOT NULL REFERENCES workers(id),
    action TEXT NOT NULL CHECK (action IN ('connect','disconnect')),
    required_revision INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    phase TEXT NOT NULL CHECK (phase IN
        ('pending','accepted','succeeded','failed','expired','unknown')),
    reason TEXT
);
CREATE UNIQUE INDEX one_command ON commands(worker_id)
    WHERE phase IN ('pending','accepted');

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    worker_id TEXT REFERENCES workers(id),
    command_id TEXT REFERENCES commands(id),
    kind TEXT NOT NULL,
    occurred_at INTEGER NOT NULL
);
CREATE INDEX history ON events(worker_id, id DESC);

CREATE TABLE notifications (
    event_id INTEGER PRIMARY KEY REFERENCES events(id),
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_at INTEGER NOT NULL,
    sent_at INTEGER
);
CREATE TABLE bot_updates (
    update_id INTEGER PRIMARY KEY,
    processed_at INTEGER NOT NULL
);

CREATE TABLE confirmations (
    id TEXT PRIMARY KEY NOT NULL,
    command TEXT NOT NULL,
    revision INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
PRAGMA user_version=1;
