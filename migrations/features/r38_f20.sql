-- Isolated Migration for R38-F20 (Batch 04)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_billing_entitlements_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    plan_tier TEXT NOT NULL,
    meter_name TEXT NOT NULL,
    units_consumed INTEGER NOT NULL DEFAULT 0,
    unit_limit INTEGER NOT NULL DEFAULT 0,
    overage_units INTEGER NOT NULL DEFAULT 0,
    estimated_amount_cents INTEGER NOT NULL DEFAULT 0,
    entitlement_state TEXT NOT NULL,
    stripe_customer_ref TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f20_tenant_updated
    ON jervis_world_billing_entitlements_f20 (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS jervis_world_billing_usage_ledger_f20 (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    entitlement_id TEXT NOT NULL,
    meter_name TEXT NOT NULL,
    units_consumed INTEGER NOT NULL,
    estimated_amount_cents INTEGER NOT NULL,
    recorded_at DOUBLE PRECISION NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_ledger_tenant
    ON jervis_world_billing_usage_ledger_f20 (tenant_id, recorded_at);
