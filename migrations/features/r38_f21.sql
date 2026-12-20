-- Isolated Migration for R38-F21 (Batch 05)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_perf_benchmark_runs_f21 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    cache_namespace TEXT NOT NULL,
    cache_key_hash TEXT NOT NULL,
    baseline_p95_ms DOUBLE PRECISION NOT NULL,
    optimized_p95_ms DOUBLE PRECISION NOT NULL,
    latency_reduction_pct DOUBLE PRECISION NOT NULL,
    coalesced_requests INTEGER NOT NULL DEFAULT 1,
    ttl_seconds INTEGER NOT NULL DEFAULT 60,
    sla_met INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f21_tenant_updated
    ON jervis_world_perf_benchmark_runs_f21 (tenant_id, updated_at);
