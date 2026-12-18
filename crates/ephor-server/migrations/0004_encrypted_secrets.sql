-- Rotatable AEAD AES-256-GCM encrypted integration secrets storage (#58).
-- Numbered 0004 intentionally to avoid collision with parallel ticket #54 (0003_*).

CREATE TABLE encrypted_secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (char_length(trim(purpose)) > 0),
    key_id TEXT NOT NULL CHECK (char_length(trim(key_id)) > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) >= 16),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_encrypted_secrets_key_id
    ON encrypted_secrets (key_id, id);

CREATE INDEX idx_encrypted_secrets_org_purpose
    ON encrypted_secrets (organization_id, purpose);
