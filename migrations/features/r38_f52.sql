-- Isolated Migration for R38-F52 (Batch 11)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_shadow_canary_f52 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    baseline_model TEXT NOT NULL,
    canary_model TEXT NOT NULL,
    sample_rate DOUBLE PRECISION NOT NULL,
    baseline_score DOUBLE PRECISION NOT NULL,
    canary_score DOUBLE PRECISION NOT NULL,
    bayesian_win_prob DOUBLE PRECISION NOT NULL,
    overhead_pct DOUBLE PRECISION NOT NULL,
    promotion_verdict TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f52_tenant_updated
    ON jervis_world_shadow_canary_f52 (tenant_id, updated_at);
