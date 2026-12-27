-- Isolated Migration for R38-F17 (Batch 04)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_storage_partition_catalog_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    table_name TEXT NOT NULL,
    partition_key TEXT NOT NULL,
    partition_bucket INTEGER NOT NULL,
    bucket_count INTEGER NOT NULL DEFAULT 16,
    time_range_label TEXT NOT NULL,
    backup_manifest_hash TEXT NOT NULL,
    object_store_uri TEXT NOT NULL,
    estimated_rows INTEGER NOT NULL DEFAULT 0,
    retention_days INTEGER NOT NULL DEFAULT 90,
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

CREATE INDEX IF NOT EXISTS idx_f17_tenant_updated
    ON jervis_world_storage_partition_catalog_f17 (tenant_id, updated_at);
