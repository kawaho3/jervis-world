-- Isolated Migration for R38-F78 (Batch 16)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_gateway_migration_f78 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    source_gateway TEXT NOT NULL,
    virtual_keys_count INTEGER NOT NULL DEFAULT 0,
    routes_translated INTEGER NOT NULL DEFAULT 0,
    custom_hooks_json TEXT NOT NULL,
    adapter_shim_generated INTEGER NOT NULL DEFAULT 0,
    adapter_shim_sha256 TEXT NOT NULL,
    dual_run_enabled INTEGER NOT NULL DEFAULT 1,
    openai_sdk_compat INTEGER NOT NULL DEFAULT 1,
    cutover_minutes DOUBLE PRECISION NOT NULL,
    cutover_sla_met INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f78_tenant_source
    ON jervis_world_gateway_migration_f78 (tenant_id, source_gateway, updated_at);
