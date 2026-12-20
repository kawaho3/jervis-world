-- Isolated Migration for R38-F08 (Batch 02)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_core_f08_state_f08 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    runtime TEXT NOT NULL,
    policy_profile TEXT NOT NULL,
    command_digest TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    policy_verdict TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f08_tenant_updated
    ON jervis_world_core_f08_state_f08 (tenant_id, updated_at);
