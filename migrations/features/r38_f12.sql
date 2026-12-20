-- Isolated Migration for R38-F12 (Batch 03)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_mcp_tool_invocations_f12 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    capability_token_hash TEXT NOT NULL,
    approval_state TEXT NOT NULL,
    requires_human_approval INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f12_tenant_updated
    ON jervis_world_mcp_tool_invocations_f12 (tenant_id, updated_at);
