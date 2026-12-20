-- Isolated Migration for R38-F54 (Batch 11)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_prompt_registry_f54 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    prompt_slug TEXT NOT NULL,
    semver TEXT NOT NULL,
    canary_tag TEXT NOT NULL,
    template_body TEXT NOT NULL,
    compacted_body TEXT NOT NULL,
    token_savings_pct DOUBLE PRECISION NOT NULL,
    previous_version_id TEXT,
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

CREATE INDEX IF NOT EXISTS idx_f54_tenant_slug
    ON jervis_world_prompt_registry_f54 (tenant_id, prompt_slug, updated_at);
