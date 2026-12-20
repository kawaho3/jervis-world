-- Isolated Migration for R38-F27 (Batch 06)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_enterprise_scim_sync_f27 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    idp_protocol TEXT NOT NULL,
    idp_issuer TEXT NOT NULL,
    scim_group_id TEXT NOT NULL,
    rebac_tuples_json TEXT NOT NULL,
    propagation_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f27_tenant_updated
    ON jervis_world_enterprise_scim_sync_f27 (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS jervis_world_enterprise_audit_ledger_f27 (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    sync_id TEXT NOT NULL,
    action TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f27_audit_tenant
    ON jervis_world_enterprise_audit_ledger_f27 (tenant_id, seq);
