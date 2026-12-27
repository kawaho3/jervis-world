-- Isolated Migration for R38-F50 (Batch 10)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_otel_spans_f50 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
    eval_score DOUBLE PRECISION NOT NULL,
    pii_scrubbed INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f50_tenant_trace
    ON jervis_world_otel_spans_f50 (tenant_id, trace_id, updated_at);
