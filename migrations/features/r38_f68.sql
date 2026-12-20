-- Isolated Migration for R38-F68 (Batch 14)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_sft_curator_f68 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    source_trace_count INTEGER NOT NULL,
    filtered_trace_count INTEGER NOT NULL,
    deduped_row_count INTEGER NOT NULL,
    pii_scrubbed_count INTEGER NOT NULL,
    min_feedback_score DOUBLE PRECISION NOT NULL,
    speedup_factor DOUBLE PRECISION NOT NULL,
    sft_jsonl TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f68_tenant_dataset
    ON jervis_world_sft_curator_f68 (tenant_id, dataset_name, updated_at);
