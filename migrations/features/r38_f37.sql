-- Isolated Migration for R38-F37 (Batch 08)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_ecosystem_federation_links_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    partner_org_id TEXT NOT NULL,
    offered_capabilities_json TEXT NOT NULL,
    negotiated_capabilities_json TEXT NOT NULL,
    handshake_signature TEXT NOT NULL,
    negotiation_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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

CREATE INDEX IF NOT EXISTS idx_f37_tenant_updated
    ON jervis_world_ecosystem_federation_links_f37 (tenant_id, updated_at);
