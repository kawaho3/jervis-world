-- Isolated Migration for R38-F49 (Batch 10)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_finops_caps_f49 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    soft_cap_usd DOUBLE PRECISION NOT NULL,
    hard_cap_usd DOUBLE PRECISION NOT NULL,
    token_limit INTEGER NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f49_tenant_scope
    ON jervis_world_finops_caps_f49 (tenant_id, scope_tag);

CREATE TABLE IF NOT EXISTS jervis_world_finops_spend_ledger_f49 (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    tokens_used INTEGER NOT NULL,
    cost_usd DOUBLE PRECISION NOT NULL,
    recorded_at DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f49_ledger_tenant_scope
    ON jervis_world_finops_spend_ledger_f49 (tenant_id, scope_tag, recorded_at);
