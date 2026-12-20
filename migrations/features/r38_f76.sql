-- Isolated Migration for R38-F76 (Batch 16)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_shadow_ai_proxy_f76 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    target_domain TEXT NOT NULL,
    sni_hostname TEXT NOT NULL,
    tls_inspect_mode TEXT NOT NULL,
    approved_bypass INTEGER NOT NULL DEFAULT 0,
    dlp_risk_score DOUBLE PRECISION NOT NULL,
    intent_category TEXT NOT NULL,
    saas_ai_logged INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f76_tenant_domain
    ON jervis_world_shadow_ai_proxy_f76 (tenant_id, target_domain, updated_at);
