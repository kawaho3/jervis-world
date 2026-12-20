-- Isolated Migration for R38-F57 (Batch 12)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_virtual_keys_f57 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    oidc_subject TEXT NOT NULL,
    oidc_issuer TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    mint_latency_ms DOUBLE PRECISION NOT NULL,
    jwks_cached_fallback INTEGER NOT NULL DEFAULT 0,
    jwks_cache_age_seconds INTEGER NOT NULL DEFAULT 0,
    scopes_json TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f57_tenant_subject
    ON jervis_world_virtual_keys_f57 (tenant_id, oidc_subject, updated_at);
