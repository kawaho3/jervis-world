-- Isolated Migration for R38-F62 (Batch 13)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_audit_ledger_f62 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    compliance_framework TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    response_sha256 TEXT NOT NULL,
    merkle_leaf_hash TEXT NOT NULL,
    prev_merkle_root TEXT NOT NULL,
    merkle_root_hash TEXT NOT NULL,
    encrypted_envelope_b64 TEXT NOT NULL,
    storage_tier TEXT NOT NULL,
    worm_locked INTEGER NOT NULL DEFAULT 0,
    payload_bytes INTEGER NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f62_tenant_trace
    ON jervis_world_audit_ledger_f62 (tenant_id, trace_id, updated_at);
