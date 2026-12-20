-- Isolated Migration for R38-F45 (Batch 09)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_pii_token_vault_f45 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    scrubbed_text TEXT NOT NULL,
    redacted_count INTEGER NOT NULL DEFAULT 0,
    token_count INTEGER NOT NULL DEFAULT 0,
    encrypted_vault_blob TEXT NOT NULL,
    vault_nonce_hex TEXT NOT NULL,
    redaction_rate_pct DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    sla_met INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f45_tenant_updated
    ON jervis_world_pii_token_vault_f45 (tenant_id, updated_at);
