-- Isolated Migration for R38-F33 (Batch 07)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_i18n_override_bundles_f33 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    locale_code TEXT NOT NULL,
    text_direction TEXT NOT NULL,
    compliance_region TEXT NOT NULL,
    messages_json TEXT NOT NULL,
    gzip_size_bytes INTEGER NOT NULL,
    bundle_sha256 TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f33_tenant_updated
    ON jervis_world_i18n_override_bundles_f33 (tenant_id, updated_at);
