-- Isolated Migration for R38-F60 (Batch 12)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_redteam_ci_f60 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    target_app TEXT NOT NULL,
    attack_categories_json TEXT NOT NULL,
    total_probes INTEGER NOT NULL,
    blocked_probes INTEGER NOT NULL,
    false_positives INTEGER NOT NULL,
    attack_block_rate_pct DOUBLE PRECISION NOT NULL,
    threshold_score DOUBLE PRECISION NOT NULL,
    compliance_passed INTEGER NOT NULL DEFAULT 0,
    zero_prod_data_verified INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f60_tenant_app
    ON jervis_world_redteam_ci_f60 (tenant_id, target_app, updated_at);
