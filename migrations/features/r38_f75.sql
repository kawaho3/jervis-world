-- Isolated Migration for R38-F75 (Batch 15)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_skill_distill_f75 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    skill_name TEXT NOT NULL,
    teacher_model TEXT NOT NULL,
    student_model TEXT NOT NULL,
    train_score_pct DOUBLE PRECISION NOT NULL,
    holdout_score_pct DOUBLE PRECISION NOT NULL,
    teacher_parity_pct DOUBLE PRECISION NOT NULL,
    parity_sla_met INTEGER NOT NULL DEFAULT 1,
    overfit_detected INTEGER NOT NULL DEFAULT 0,
    cost_reduction_pct DOUBLE PRECISION NOT NULL,
    tenant_owned_weights INTEGER NOT NULL DEFAULT 1,
    weights_sha256 TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f75_tenant_skill
    ON jervis_world_skill_distill_f75 (tenant_id, skill_name, updated_at);
