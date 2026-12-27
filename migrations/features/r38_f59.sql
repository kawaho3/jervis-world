-- Isolated Migration for R38-F59 (Batch 12)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_context_pruner_f59 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    source_chunk_count INTEGER NOT NULL,
    deduped_chunk_count INTEGER NOT NULL,
    original_tokens INTEGER NOT NULL,
    pruned_tokens INTEGER NOT NULL,
    token_reduction_pct DOUBLE PRECISION NOT NULL,
    similarity_floor DOUBLE PRECISION NOT NULL,
    measured_similarity DOUBLE PRECISION NOT NULL,
    citations_preserved_count INTEGER NOT NULL,
    pruned_text TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f59_tenant_updated
    ON jervis_world_context_pruner_f59 (tenant_id, updated_at);
