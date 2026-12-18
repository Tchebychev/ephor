-- Standard Webhooks v1.0.0 outbound delivery configuration and dead-letter queue (#63).
-- Numbered 0010 intentionally to avoid collision with parallel Wave 6 tickets (#59..#62 -> 0006..0009).

CREATE TABLE outbound_webhooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(btrim(name)) > 0),
    target_url TEXT NOT NULL CHECK (char_length(btrim(target_url)) > 0),
    signing_secret_id UUID NOT NULL REFERENCES encrypted_secrets(id) ON DELETE CASCADE,
    subscribed_events TEXT[] NOT NULL CHECK (
        cardinality(subscribed_events) > 0
        AND subscribed_events <@ ARRAY[
            'scan.completed',
            'quality_gate.failed',
            'alert.opened',
            'alert.triaged',
            'suppression.added'
        ]::TEXT[]
    ),
    min_severity TEXT CHECK (
        min_severity IS NULL
        OR min_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_outbound_webhooks_org_enabled
    ON outbound_webhooks (organization_id, enabled, project_id);

CREATE INDEX idx_outbound_webhooks_project
    ON outbound_webhooks (project_id)
    WHERE project_id IS NOT NULL;

CREATE TABLE webhook_deliveries (
    id TEXT PRIMARY KEY CHECK (id LIKE 'msg_%' AND char_length(id) >= 8),
    webhook_id UUID NOT NULL REFERENCES outbound_webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'scan.completed',
            'quality_gate.failed',
            'alert.opened',
            'alert.triaged',
            'suppression.added',
            'webhook.test'
        )
    ),
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    last_http_status INTEGER,
    last_error TEXT,
    next_retry_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_webhook_deliveries_webhook_created
    ON webhook_deliveries (webhook_id, created_at DESC, id DESC);

CREATE INDEX idx_webhook_deliveries_webhook_status_created
    ON webhook_deliveries (webhook_id, status, created_at DESC, id DESC);
