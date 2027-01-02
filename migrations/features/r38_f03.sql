-- Isolated Migration for R38-F03 (Batch 01)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_core_f03_state_f03 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    direction TEXT NOT NULL,
    verdict TEXT NOT NULL,
    redacted_text TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    lamport_clock BIGINT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f03_tenant_updated
    ON jervis_world_core_f03_state_f03 (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS jervis_world_core_f03_lamport_clocks (
    tenant_id TEXT PRIMARY KEY,
    lamport_clock BIGINT NOT NULL
);

-- Only repository initialization records a completed data upgrade.
CREATE TABLE IF NOT EXISTS jw_f03_upgrade (revision INTEGER PRIMARY KEY);
