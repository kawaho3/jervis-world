-- Isolated Migration for R38-F34 (Batch 07)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_mobile_sync_cursors_f34 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    device_id TEXT NOT NULL,
    storage_backend TEXT NOT NULL,
    sync_cursor INTEGER NOT NULL DEFAULT 0,
    pending_mutations_json TEXT NOT NULL,
    push_endpoint_sha256 TEXT NOT NULL,
    lighthouse_pwa_score INTEGER NOT NULL DEFAULT 100,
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

CREATE INDEX IF NOT EXISTS idx_f34_tenant_updated
    ON jervis_world_mobile_sync_cursors_f34 (tenant_id, updated_at);
