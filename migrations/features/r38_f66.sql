-- Isolated Migration for R38-F66 (Batch 14)
-- SQLite WAL & PostgreSQL-compatible DDL

CREATE TABLE IF NOT EXISTS jervis_world_voice_proxy_f66 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    tts_provider TEXT NOT NULL,
    stt_provider TEXT NOT NULL,
    vad_threshold DOUBLE PRECISION NOT NULL,
    proxy_jitter_ms DOUBLE PRECISION NOT NULL,
    end_to_end_latency_ms DOUBLE PRECISION NOT NULL,
    jitter_sla_met INTEGER NOT NULL DEFAULT 1,
    bridge_sla_met INTEGER NOT NULL DEFAULT 1,
    ephemeral_audio_ram_only INTEGER NOT NULL DEFAULT 1,
    ws_dropped INTEGER NOT NULL DEFAULT 0,
    stateful_reconnect_used INTEGER NOT NULL DEFAULT 0,
    reconnect_token TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_f66_tenant_tts
    ON jervis_world_voice_proxy_f66 (tenant_id, tts_provider, updated_at);
