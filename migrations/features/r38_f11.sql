-- Isolated Migration for R38-F11 (Batch 03)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_telemetry_slo_windows_f11 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    service_name TEXT NOT NULL,
    window_label TEXT NOT NULL,
    trace_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    sampled_count INTEGER NOT NULL DEFAULT 0,
    error_retention_rate DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    cpu_overhead_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cost_anomaly_count INTEGER NOT NULL DEFAULT 0,
    slo_verdict TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f11_tenant_updated
    ON jervis_world_telemetry_slo_windows_f11 (tenant_id, updated_at);
