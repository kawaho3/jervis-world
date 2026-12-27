-- Isolated Migration for R38-F58 (Batch 12)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_provider_failover_f58 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    primary_provider TEXT NOT NULL,
    fallback_provider TEXT NOT NULL,
    ewma_ttft_ms DOUBLE PRECISION NOT NULL,
    error_rate_pct DOUBLE PRECISION NOT NULL,
    http_status_code INTEGER NOT NULL,
    required_context_tokens INTEGER NOT NULL,
    fallback_context_window INTEGER NOT NULL,
    active_provider TEXT NOT NULL,
    failover_triggered INTEGER NOT NULL DEFAULT 0,
    failover_switch_ms DOUBLE PRECISION NOT NULL,
    breaker_state TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f58_tenant_provider
    ON jervis_world_provider_failover_f58 (tenant_id, primary_provider, updated_at);

CREATE TABLE IF NOT EXISTS jw_f58_breakers (
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    ewma DOUBLE PRECISION NOT NULL,
    blocked_until DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (tenant_id, provider)
);

CREATE TABLE IF NOT EXISTS jw_f58_probes (
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (tenant_id, provider)
);
