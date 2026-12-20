-- Isolated Migration for R38-F70 (Batch 14)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_vpc_provider_plugin_f70 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    plugin_name TEXT NOT NULL,
    adapter_type TEXT NOT NULL,
    vpc_endpoint_url TEXT NOT NULL,
    mtls_enabled INTEGER NOT NULL DEFAULT 1,
    vpc_only_egress INTEGER NOT NULL DEFAULT 1,
    onboard_minutes DOUBLE PRECISION NOT NULL,
    onboard_sla_met INTEGER NOT NULL DEFAULT 1,
    schema_drift_detected INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f70_tenant_plugin
    ON jervis_world_vpc_provider_plugin_f70 (tenant_id, plugin_name, updated_at);
