-- Isolated Migration for R38-F24 (Batch 05)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_document_export_jobs_f24 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    template_name TEXT NOT NULL,
    brand_theme TEXT NOT NULL,
    export_format TEXT NOT NULL,
    ast_sections_count INTEGER NOT NULL DEFAULT 0,
    deterministic_html_sha256 TEXT NOT NULL,
    render_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    sla_met INTEGER NOT NULL DEFAULT 1,
    job_state TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f24_tenant_updated
    ON jervis_world_document_export_jobs_f24 (tenant_id, updated_at);
