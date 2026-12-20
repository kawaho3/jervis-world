-- Isolated Migration for R38-F39 (Batch 08)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_desktop_sync_state_f39 (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    os_platform TEXT NOT NULL,
    air_gapped_mode INTEGER NOT NULL DEFAULT 0,
    last_seq INTEGER NOT NULL DEFAULT 0,
    pending_ops_jsonb TEXT NOT NULL,
    cold_launch_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    idle_ram_mb DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f39_tenant_updated
    ON jervis_world_desktop_sync_state_f39 (tenant_id, updated_at);
