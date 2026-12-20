-- Isolated Migration for R38-F72 (Batch 15)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_desktop_hub_f72 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    runtime_engine TEXT NOT NULL,
    model_gguf TEXT NOT NULL,
    available_ram_gb DOUBLE PRECISION NOT NULL,
    required_ram_gb DOUBLE PRECISION NOT NULL,
    recommended_quant TEXT NOT NULL,
    quantization_advised INTEGER NOT NULL DEFAULT 0,
    model_start_seconds DOUBLE PRECISION NOT NULL,
    start_sla_met INTEGER NOT NULL DEFAULT 1,
    mcp_firewall_enabled INTEGER NOT NULL DEFAULT 1,
    offline_localhost_only INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f72_tenant_runtime
    ON jervis_world_desktop_hub_f72 (tenant_id, runtime_engine, updated_at);
