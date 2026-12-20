-- Isolated Migration for R38-F42 (Batch 09)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_hybrid_router_decisions_f42 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    complexity_score DOUBLE PRECISION NOT NULL,
    contains_pii INTEGER NOT NULL DEFAULT 0,
    selected_tier TEXT NOT NULL,
    cloud_spend_cut_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f42_tenant_updated
    ON jervis_world_hybrid_router_decisions_f42 (tenant_id, updated_at);
