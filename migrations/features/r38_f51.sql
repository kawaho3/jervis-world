-- Isolated Migration for R38-F51 (Batch 11)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_model_pricing_f51 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    input_cost_per_1m DOUBLE PRECISION NOT NULL,
    output_cost_per_1m DOUBLE PRECISION NOT NULL,
    cached_input_cost_per_1m DOUBLE PRECISION NOT NULL,
    latency_p50_ms DOUBLE PRECISION NOT NULL,
    quality_score DOUBLE PRECISION NOT NULL,
    pareto_rank DOUBLE PRECISION NOT NULL,
    fallback_tier TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f51_tenant_pareto
    ON jervis_world_model_pricing_f51 (tenant_id, pareto_rank DESC);
