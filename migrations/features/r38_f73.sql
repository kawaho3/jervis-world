-- Isolated Migration for R38-F73 (Batch 15)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_airgapped_k8s_f73 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    cluster_name TEXT NOT NULL,
    helm_chart_version TEXT NOT NULL,
    helm_chart_sha256 TEXT NOT NULL,
    fips_mode INTEGER NOT NULL DEFAULT 1,
    air_gapped_zero_egress INTEGER NOT NULL DEFAULT 1,
    offline_deploy_minutes DOUBLE PRECISION NOT NULL,
    deploy_sla_met INTEGER NOT NULL DEFAULT 1,
    cve_critical_count INTEGER NOT NULL DEFAULT 0,
    sbom_slsa_signed INTEGER NOT NULL DEFAULT 1,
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

CREATE INDEX IF NOT EXISTS idx_f73_tenant_cluster
    ON jervis_world_airgapped_k8s_f73 (tenant_id, cluster_name, updated_at);
