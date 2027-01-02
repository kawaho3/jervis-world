-- Isolated Migration for R38-F01 (Batch 01)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_core_f01_state_f01 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    query TEXT NOT NULL,
    selected_provider TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    complexity_score DOUBLE PRECISION NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f01_tenant_updated
    ON jervis_world_core_f01_state_f01 (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS jw_f01_dispatches (
    tenant_id TEXT NOT NULL,
    route_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    elapsed_ms DOUBLE PRECISION,
    PRIMARY KEY (tenant_id, route_id)
);

CREATE TABLE IF NOT EXISTS jw_f01_retired_keys (
    tenant_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, key_hash)
);
