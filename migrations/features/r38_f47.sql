-- Isolated Migration for R38-F47 (Batch 10)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_semantic_cache_entries_f47 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    tenant_salted_key TEXT NOT NULL,
    prefix_hash TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    response_text TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f47_tenant_prefix
    ON jervis_world_semantic_cache_entries_f47 (tenant_id, prefix_hash);
