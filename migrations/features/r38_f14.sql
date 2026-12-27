-- Isolated Migration for R38-F14 (Batch 03)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_search_sync_checkpoints_f14 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    corpus_name TEXT NOT NULL,
    query_text TEXT NOT NULL,
    rrf_k INTEGER NOT NULL DEFAULT 60,
    top_k INTEGER NOT NULL DEFAULT 5,
    result_count INTEGER NOT NULL DEFAULT 0,
    top_doc_id TEXT NOT NULL DEFAULT '',
    top_rrf_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    checkpoint_cursor TEXT NOT NULL,
    results_json TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f14_tenant_updated
    ON jervis_world_search_sync_checkpoints_f14 (tenant_id, updated_at);
