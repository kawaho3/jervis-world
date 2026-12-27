-- Isolated Migration for R38-F64 (Batch 13)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_chargeback_meter_f64 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    repo_slug TEXT NOT NULL,
    stripe_customer_id TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    unit_cost_per_1k_usd DOUBLE PRECISION NOT NULL,
    total_cost_usd DOUBLE PRECISION NOT NULL,
    baseline_hourly_usd DOUBLE PRECISION NOT NULL,
    anomaly_alert INTEGER NOT NULL DEFAULT 0,
    late_stream_flush INTEGER NOT NULL DEFAULT 0,
    stripe_event_id TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS jervis_world_chargeback_ledger_f64 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    meter_id TEXT NOT NULL,
    repo_slug TEXT NOT NULL,
    total_tokens INTEGER NOT NULL,
    total_cost_usd DOUBLE PRECISION NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f64_tenant_repo
    ON jervis_world_chargeback_meter_f64 (tenant_id, repo_slug, updated_at);

CREATE INDEX IF NOT EXISTS idx_f64_ledger_tenant
    ON jervis_world_chargeback_ledger_f64 (tenant_id, created_at);
