-- Isolated Migration for R38-F43 (Batch 09)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_multi_lora_adapters_f43 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    base_model TEXT NOT NULL,
    adapter_name TEXT NOT NULL,
    lora_rank INTEGER NOT NULL,
    weights_sha256 TEXT NOT NULL,
    lru_pinned INTEGER NOT NULL DEFAULT 0,
    swap_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f43_tenant_updated
    ON jervis_world_multi_lora_adapters_f43 (tenant_id, updated_at);
