-- Isolated Migration for R38-F56 (Batch 12)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_geo_egress_f56 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    compliance_regime TEXT NOT NULL,
    allowed_iso_countries_json TEXT NOT NULL,
    target_iso_country TEXT NOT NULL,
    tunnel_node TEXT NOT NULL,
    regional_pool TEXT NOT NULL,
    tunnel_latency_ms DOUBLE PRECISION NOT NULL,
    regional_pool_failover INTEGER NOT NULL DEFAULT 0,
    provider_endpoint TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f56_tenant_regime
    ON jervis_world_geo_egress_f56 (tenant_id, compliance_regime, updated_at);
