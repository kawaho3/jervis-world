-- Isolated Migration for R38-F28 (Batch 06)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_graph_sync_entities_f28 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    graph_namespace TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    two_hop_context_json TEXT NOT NULL,
    query_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f28_tenant_updated
    ON jervis_world_graph_sync_entities_f28 (tenant_id, updated_at);
