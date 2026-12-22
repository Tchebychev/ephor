-- Store actual processing/HTTP-attempt times for passive webhook health checks.

ALTER TABLE webhook_deliveries
    ADD COLUMN last_attempt_at TIMESTAMPTZ;

CREATE INDEX idx_webhook_deliveries_last_attempt
    ON webhook_deliveries (webhook_id, last_attempt_at DESC)
    WHERE last_attempt_at IS NOT NULL;

CREATE INDEX idx_webhook_deliveries_last_success
    ON webhook_deliveries (webhook_id, delivered_at DESC)
    WHERE delivered_at IS NOT NULL;
