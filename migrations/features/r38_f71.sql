-- Isolated Migration for R38-F71 (Batch 15)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_admin_console_f71 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    workspace_slug TEXT NOT NULL,
    active_panels_json TEXT NOT NULL,
    oidc_rbac_enforced INTEGER NOT NULL DEFAULT 1,
    dashboard_load_ms DOUBLE PRECISION NOT NULL,
    load_sla_met INTEGER NOT NULL DEFAULT 1,
    log_row_count INTEGER NOT NULL DEFAULT 0,
    clickhouse_offload_used INTEGER NOT NULL DEFAULT 0,
    copilot_policy_digest TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f71_tenant_ws
    ON jervis_world_admin_console_f71 (tenant_id, workspace_slug, updated_at);
