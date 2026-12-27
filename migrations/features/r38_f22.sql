-- Isolated Migration for R38-F22 (Batch 05)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_collab_crdt_snapshots_f22 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    document_id TEXT NOT NULL,
    state_vector_json TEXT NOT NULL,
    merged_state_json TEXT NOT NULL,
    active_editors_json TEXT NOT NULL,
    propagation_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    sla_met INTEGER NOT NULL DEFAULT 1,
    state_digest TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f22_tenant_updated
    ON jervis_world_collab_crdt_snapshots_f22 (tenant_id, updated_at);
