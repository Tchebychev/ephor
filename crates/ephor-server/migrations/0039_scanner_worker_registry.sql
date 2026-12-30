CREATE TABLE scanner_workers (
    worker_id TEXT PRIMARY KEY CHECK (char_length(btrim(worker_id)) > 0),
    concurrency INTEGER NOT NULL CHECK (concurrency >= 1),
    lease_timeout_secs BIGINT NOT NULL CHECK (lease_timeout_secs > 0),
    heartbeat_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (lease_expires_at > heartbeat_at)
);

CREATE INDEX idx_scanner_workers_lease_expires_at
    ON scanner_workers (lease_expires_at);
