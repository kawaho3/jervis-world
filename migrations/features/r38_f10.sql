-- Isolated Migration for R38-F10 (Batch 02)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_ai_routing_traces_f10 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    selected_provider TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    pareto_score DOUBLE PRECISION NOT NULL,
    dlp_verdict TEXT NOT NULL,
    redacted_prompt TEXT NOT NULL,
    latency_budget_ms INTEGER NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f10_tenant_updated
    ON jervis_world_ai_routing_traces_f10 (tenant_id, updated_at);

-- Only repository initialization records a completed data upgrade.
CREATE TABLE IF NOT EXISTS jw_f10_upgrade (revision INTEGER PRIMARY KEY);
