-- Isolated Migration for R38-F61 (Batch 13)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_gpu_autoscale_f61 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    gpu_sku TEXT NOT NULL,
    runtime_engine TEXT NOT NULL,
    queue_depth INTEGER NOT NULL,
    target_replicas INTEGER NOT NULL,
    spot_price_usd_hr DOUBLE PRECISION NOT NULL,
    on_demand_price_usd_hr DOUBLE PRECISION NOT NULL,
    savings_pct DOUBLE PRECISION NOT NULL,
    cold_start_seconds DOUBLE PRECISION NOT NULL,
    cold_start_sla_met INTEGER NOT NULL DEFAULT 1,
    weights_encrypted INTEGER NOT NULL DEFAULT 1,
    spot_preempted INTEGER NOT NULL DEFAULT 0,
    overflow_target TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f61_tenant_sku
    ON jervis_world_gpu_autoscale_f61 (tenant_id, gpu_sku, updated_at);
