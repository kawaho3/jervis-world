-- Isolated Migration for R38-F63 (Batch 13)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_reasoning_governor_f63 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model_id TEXT NOT NULL,
    complexity_score DOUBLE PRECISION NOT NULL,
    confidence_score DOUBLE PRECISION NOT NULL,
    base_effort TEXT NOT NULL,
    effective_effort TEXT NOT NULL,
    max_budget_tokens INTEGER NOT NULL,
    thinking_token_cap INTEGER NOT NULL,
    estimated_spend_reduction_pct DOUBLE PRECISION NOT NULL,
    classify_latency_ms DOUBLE PRECISION NOT NULL,
    auto_escalated INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f63_tenant_model
    ON jervis_world_reasoning_governor_f63 (tenant_id, model_id, updated_at);
