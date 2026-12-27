-- Isolated Migration for R38-F74 (Batch 15)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_semantic_ratelimit_f74 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model_tier TEXT NOT NULL,
    tpm_limit INTEGER NOT NULL,
    requested_tokens INTEGER NOT NULL,
    net_charged_tokens INTEGER NOT NULL,
    refunded_tokens INTEGER NOT NULL DEFAULT 0,
    active_streams INTEGER NOT NULL,
    max_concurrent_streams INTEGER NOT NULL,
    check_latency_ms DOUBLE PRECISION NOT NULL,
    check_sla_met INTEGER NOT NULL DEFAULT 1,
    allowed INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f74_tenant_tier
    ON jervis_world_semantic_ratelimit_f74 (tenant_id, model_tier, updated_at);
