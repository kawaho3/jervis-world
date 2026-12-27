-- Isolated Migration for R38-F40 (Batch 08)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_platform_integration_bindings_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    platform_id TEXT NOT NULL,
    participating_repos_json TEXT NOT NULL,
    binding_status TEXT NOT NULL,
    zed_token TEXT NOT NULL,
    event_hop_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    fallback_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    standalone_verified INTEGER NOT NULL DEFAULT 1,
    sla_met INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f40_tenant_updated
    ON jervis_world_platform_integration_bindings_f40 (tenant_id, updated_at);
