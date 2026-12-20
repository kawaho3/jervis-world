-- Isolated Migration for R38-F53 (Batch 11)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_batch_jobs_f53 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    urgency TEXT NOT NULL,
    sla_minutes INTEGER NOT NULL,
    sync_cost_usd DOUBLE PRECISION NOT NULL,
    effective_cost_usd DOUBLE PRECISION NOT NULL,
    savings_pct DOUBLE PRECISION NOT NULL,
    auto_promoted_sync INTEGER NOT NULL DEFAULT 0,
    encrypted_payload_b64 TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f53_tenant_provider
    ON jervis_world_batch_jobs_f53 (tenant_id, provider, updated_at);
