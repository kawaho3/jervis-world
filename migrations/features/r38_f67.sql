-- Isolated Migration for R38-F67 (Batch 14)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_eu_ai_act_pack_f67 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model_id TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    template_version TEXT NOT NULL,
    dlp_incidents_blocked INTEGER NOT NULL DEFAULT 0,
    risk_log_entries INTEGER NOT NULL DEFAULT 0,
    audit_fields_filled_pct DOUBLE PRECISION NOT NULL,
    regulator_ready INTEGER NOT NULL DEFAULT 1,
    evidence_sha256 TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f67_tenant_model
    ON jervis_world_eu_ai_act_pack_f67 (tenant_id, model_id, updated_at);
