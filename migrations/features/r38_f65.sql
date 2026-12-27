-- Isolated Migration for R38-F65 (Batch 13)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_edge_mesh_f65 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model_gguf TEXT NOT NULL,
    peer_nodes_json TEXT NOT NULL,
    selected_peer_id TEXT NOT NULL,
    dropped_peer_id TEXT NOT NULL,
    seamless_retry_used INTEGER NOT NULL DEFAULT 0,
    pooled_tok_per_sec DOUBLE PRECISION NOT NULL,
    throughput_sla_met INTEGER NOT NULL DEFAULT 1,
    mtls_verified INTEGER NOT NULL DEFAULT 1,
    on_device_only INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f65_tenant_model
    ON jervis_world_edge_mesh_f65 (tenant_id, model_gguf, updated_at);
