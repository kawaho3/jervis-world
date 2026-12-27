-- Isolated Migration for R38-F80 (Batch 16)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_autonomous_nl_exec_f80 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    mcp_tool TEXT NOT NULL,
    prompt_summary TEXT NOT NULL,
    max_cost_usd_per_request DOUBLE PRECISION NOT NULL,
    latency_sla_ms DOUBLE PRECISION NOT NULL,
    security_scanner_hard_block INTEGER NOT NULL DEFAULT 1,
    byok_zero_markup INTEGER NOT NULL DEFAULT 1,
    security_blocked INTEGER NOT NULL DEFAULT 0,
    requires_hitl_approval INTEGER NOT NULL DEFAULT 0,
    hitl_approved INTEGER NOT NULL DEFAULT 0,
    rollback_policy_version TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f80_tenant_tool
    ON jervis_world_autonomous_nl_exec_f80 (tenant_id, mcp_tool, updated_at);
