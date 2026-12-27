-- Isolated Migration for R38-F25 (Batch 05)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_experiment_assignments_f25 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    rollout_pct DOUBLE PRECISION NOT NULL,
    bucket_value DOUBLE PRECISION NOT NULL,
    assigned_variant TEXT NOT NULL,
    eval_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f25_tenant_updated
    ON jervis_world_experiment_assignments_f25 (tenant_id, updated_at);
