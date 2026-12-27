-- Isolated Migration for R38-F79 (Batch 16)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_openweight_audit_f79 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model_name TEXT NOT NULL,
    weight_license TEXT NOT NULL,
    hardware_combo TEXT NOT NULL,
    vram_gb DOUBLE PRECISION NOT NULL,
    blended_cost_per_1m_usd DOUBLE PRECISION NOT NULL,
    commercial_safe INTEGER NOT NULL DEFAULT 1,
    quarantined_trap INTEGER NOT NULL DEFAULT 0,
    economics_sla_met INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f79_tenant_model
    ON jervis_world_openweight_audit_f79 (tenant_id, model_name, updated_at);
