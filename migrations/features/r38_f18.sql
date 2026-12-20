-- Isolated Migration for R38-F18 (Batch 04)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_security_audit_ledger_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    cipher_algorithm TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    auth_tag_b64 TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    prev_ledger_hash TEXT NOT NULL,
    ledger_hash TEXT NOT NULL,
    rebac_relation TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, nonce_b64)
);

CREATE INDEX IF NOT EXISTS idx_f18_tenant_updated
    ON jervis_world_security_audit_ledger_f18 (tenant_id, updated_at);
