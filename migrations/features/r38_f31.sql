-- Isolated Migration for R38-F31 (Batch 07)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_deployment_release_meta_f31 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    release_tag TEXT NOT NULL,
    helm_chart_version TEXT NOT NULL,
    air_gapped INTEGER NOT NULL DEFAULT 1,
    image_digests_json TEXT NOT NULL,
    reconcile_manifest_sha256 TEXT NOT NULL,
    cold_boot_seconds DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    sla_met INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f31_tenant_updated
    ON jervis_world_deployment_release_meta_f31 (tenant_id, updated_at);
