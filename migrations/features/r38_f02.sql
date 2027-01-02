-- Isolated Migration for R38-F02 (Batch 01)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_core_f02_state_f02 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    server_url TEXT NOT NULL,
    scan_status TEXT NOT NULL,
    risk_score DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    request_hash TEXT,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_jervis_world_core_f02_state_f02_updated
    ON jervis_world_core_f02_state_f02 (tenant_id, updated_at);

CREATE INDEX IF NOT EXISTS idx_jervis_world_core_f02_state_f02_created
    ON jervis_world_core_f02_state_f02 (tenant_id, created_at DESC, id DESC);
