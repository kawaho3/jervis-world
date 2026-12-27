-- Isolated Migration for R38-F23 (Batch 05)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_report_schedules_f23 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    dashboard_id TEXT NOT NULL,
    report_title TEXT NOT NULL,
    cron_expression TEXT NOT NULL,
    embed_token_jti TEXT NOT NULL,
    embed_token_signature TEXT NOT NULL,
    token_ttl_seconds INTEGER NOT NULL DEFAULT 300,
    widget_render_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f23_tenant_updated
    ON jervis_world_report_schedules_f23 (tenant_id, updated_at);
