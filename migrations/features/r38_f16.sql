-- Isolated Migration for R38-F16 (Batch 04)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_api_key_grants_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    contract_version TEXT NOT NULL,
    sdk_language TEXT NOT NULL,
    schema_digest TEXT NOT NULL,
    grant_scopes_json TEXT NOT NULL,
    api_key_prefix TEXT NOT NULL,
    is_frozen INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f16_tenant_updated
    ON jervis_world_api_key_grants_f16 (tenant_id, updated_at);
