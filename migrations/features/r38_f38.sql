-- Isolated Migration for R38-F38 (Batch 08)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_web_workspace_sessions_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    active_route TEXT NOT NULL,
    theme TEXT NOT NULL,
    prefs_jsonb TEXT NOT NULL,
    lcp_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f38_tenant_updated
    ON jervis_world_web_workspace_sessions_f38 (tenant_id, updated_at);
