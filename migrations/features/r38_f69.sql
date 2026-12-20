-- Isolated Migration for R38-F69 (Batch 14)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_swarm_loop_guard_f69 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    cycle_hash TEXT NOT NULL,
    current_depth INTEGER NOT NULL,
    max_depth INTEGER NOT NULL,
    steps_used INTEGER NOT NULL,
    step_budget INTEGER NOT NULL,
    repeated_cycle_count INTEGER NOT NULL,
    warning_issued INTEGER NOT NULL DEFAULT 0,
    terminated INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_f69_tenant_trace
    ON jervis_world_swarm_loop_guard_f69 (tenant_id, trace_id, updated_at);
