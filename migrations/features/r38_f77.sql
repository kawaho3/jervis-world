-- Isolated Migration for R38-F77 (Batch 16)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_multiregion_sync_f77 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    primary_region TEXT NOT NULL,
    replica_regions_json TEXT NOT NULL,
    gdpr_eu_pinned INTEGER NOT NULL DEFAULT 1,
    local_pop_hop_ms DOUBLE PRECISION NOT NULL,
    pop_sla_met INTEGER NOT NULL DEFAULT 1,
    split_brain_detected INTEGER NOT NULL DEFAULT 0,
    crdt_merged_state_digest TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f77_tenant_region
    ON jervis_world_multiregion_sync_f77 (tenant_id, primary_region, updated_at);
