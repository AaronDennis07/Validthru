-- Validthru initial schema. All timestamps are unix seconds (UTC).

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_expires ON sessions(expires_at);

CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL,
    token_hash   TEXT    NOT NULL UNIQUE,
    prefix       TEXT    NOT NULL,
    created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE agents (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    token_hash       TEXT    NOT NULL UNIQUE,
    token_prefix     TEXT    NOT NULL,
    hostname         TEXT    NOT NULL DEFAULT '',
    os               TEXT    NOT NULL DEFAULT '',
    arch             TEXT    NOT NULL DEFAULT '',
    version          TEXT    NOT NULL DEFAULT '',
    last_ip          TEXT    NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 0,
    labels           TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    last_seen_at     INTEGER
);

CREATE TABLE monitors (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL,
    host             TEXT    NOT NULL,
    port             INTEGER NOT NULL,
    server_name      TEXT    NOT NULL DEFAULT '',
    protocol         TEXT    NOT NULL DEFAULT 'tls',
    interval_seconds INTEGER NOT NULL,
    enabled          INTEGER NOT NULL DEFAULT 1,
    labels           TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    last_scan_at     INTEGER,
    next_scan_at     INTEGER NOT NULL DEFAULT 0,
    UNIQUE (host, port, server_name, protocol)
);
CREATE INDEX monitors_next_scan ON monitors(enabled, next_scan_at);

-- certificates holds the latest observation per (source, location).
CREATE TABLE certificates (
    id                  INTEGER PRIMARY KEY,
    source_kind         TEXT    NOT NULL CHECK (source_kind IN ('monitor', 'agent')),
    source_id           INTEGER NOT NULL,
    location            TEXT    NOT NULL,
    location_kind       TEXT    NOT NULL DEFAULT 'endpoint',
    fingerprint         TEXT    NOT NULL DEFAULT '',
    subject_cn          TEXT    NOT NULL DEFAULT '',
    subject             TEXT    NOT NULL DEFAULT '',
    sans                TEXT    NOT NULL DEFAULT '[]',
    issuer_cn           TEXT    NOT NULL DEFAULT '',
    issuer_org          TEXT    NOT NULL DEFAULT '',
    issuer              TEXT    NOT NULL DEFAULT '',
    serial              TEXT    NOT NULL DEFAULT '',
    not_before          INTEGER,
    not_after           INTEGER,
    key_algorithm       TEXT    NOT NULL DEFAULT '',
    key_size            INTEGER NOT NULL DEFAULT 0,
    signature_algorithm TEXT    NOT NULL DEFAULT '',
    is_ca               INTEGER NOT NULL DEFAULT 0,
    self_signed         INTEGER NOT NULL DEFAULT 0,
    chain_valid         INTEGER,            -- NULL = not checked
    chain_error         TEXT    NOT NULL DEFAULT '',
    hostname_valid      INTEGER,
    hostname_error      TEXT    NOT NULL DEFAULT '',
    tls_version         TEXT    NOT NULL DEFAULT '',
    pem_chain           TEXT    NOT NULL DEFAULT '[]',
    labels              TEXT    NOT NULL DEFAULT '{}',
    last_error          TEXT    NOT NULL DEFAULT '',
    first_seen_at       INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    UNIQUE (source_kind, source_id, location)
);
CREATE INDEX certificates_not_after ON certificates(not_after);
CREATE INDEX certificates_fingerprint ON certificates(fingerprint);

CREATE TABLE certificate_events (
    id             INTEGER PRIMARY KEY,
    certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    type           TEXT    NOT NULL,
    fingerprint    TEXT    NOT NULL DEFAULT '',
    not_after      INTEGER,
    message        TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL
);
CREATE INDEX certificate_events_cert ON certificate_events(certificate_id, created_at);

CREATE TABLE webhooks (
    id                INTEGER PRIMARY KEY,
    name              TEXT    NOT NULL,
    url               TEXT    NOT NULL,
    secret            TEXT    NOT NULL DEFAULT '',
    format            TEXT    NOT NULL DEFAULT 'json',
    headers           TEXT    NOT NULL DEFAULT '{}',
    events            TEXT    NOT NULL DEFAULT '[]',
    expiry_thresholds TEXT    NOT NULL DEFAULT '[30,14,7,1]',
    filter_source     TEXT    NOT NULL DEFAULT '',
    filter_labels     TEXT    NOT NULL DEFAULT '{}',
    filter_match      TEXT    NOT NULL DEFAULT '',
    enabled           INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

-- alert_state de-duplicates notifications: a row means "this webhook has
-- already been told about this condition for this subject".
CREATE TABLE alert_state (
    webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    subject    TEXT    NOT NULL,
    event_key  TEXT    NOT NULL,
    fired_at   INTEGER NOT NULL,
    PRIMARY KEY (webhook_id, subject, event_key)
);

CREATE TABLE webhook_deliveries (
    id              INTEGER PRIMARY KEY,
    webhook_id      INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_id        TEXT    NOT NULL,
    event_type      TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'pending',
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    response_code   INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    completed_at    INTEGER
);
CREATE INDEX webhook_deliveries_pending ON webhook_deliveries(status, next_attempt_at);
CREATE INDEX webhook_deliveries_webhook ON webhook_deliveries(webhook_id, created_at);
