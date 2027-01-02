-- Isolated Migration for R38-F04 (Batch 01)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_core_f04_state_f04 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    budget_tokens INTEGER NOT NULL,
    consumed_tokens INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f04_tenant_updated
    ON jervis_world_core_f04_state_f04 (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS jervis_world_core_f04_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    budget_id TEXT NOT NULL,
    tokens_delta INTEGER NOT NULL,
    reason TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f04_ledger_tenant_budget
    ON jervis_world_core_f04_ledger (tenant_id, budget_id, created_at);

CREATE TABLE IF NOT EXISTS jw_f04_holds (
    tenant_id TEXT NOT NULL,
    budget_id TEXT NOT NULL REFERENCES jervis_world_core_f04_state_f04(id),
    request_key TEXT NOT NULL,
    reserved INTEGER NOT NULL CHECK (reserved > 0),
    measured INTEGER CHECK (measured >= 0 AND measured <= reserved),
    created_at DOUBLE PRECISION NOT NULL,
    settled_at DOUBLE PRECISION,
    PRIMARY KEY (tenant_id, budget_id, request_key)
);

CREATE INDEX IF NOT EXISTS idx_f04_pending_by_budget
    ON jw_f04_holds (tenant_id, budget_id, created_at, request_key)
    WHERE measured IS NULL;
