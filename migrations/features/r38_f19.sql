-- Isolated Migration for R38-F19 (Batch 04)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_onboarding_progress_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    template_id TEXT NOT NULL,
    source_format TEXT NOT NULL,
    onboarding_step TEXT NOT NULL,
    imported_count INTEGER NOT NULL DEFAULT 0,
    validation_errors_json TEXT NOT NULL,
    progress_pct INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f19_tenant_updated
    ON jervis_world_onboarding_progress_f19 (tenant_id, updated_at);
