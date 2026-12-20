-- Isolated Migration for R38-F30 (Batch 06)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_ocr_extraction_jobs_f30 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    attachment_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 1,
    confidence_score DOUBLE PRECISION NOT NULL,
    selected_engine TEXT NOT NULL,
    word_boxes_json TEXT NOT NULL,
    markdown_table TEXT NOT NULL,
    ms_per_page DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f30_tenant_updated
    ON jervis_world_ocr_extraction_jobs_f30 (tenant_id, updated_at);
