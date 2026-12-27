"""R38-F66: Real-Time Streaming Audio/Voice Proxy."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F66 = "com.kestrel.r38.realtime_streaming_audio_voice_proxy.v1"
JITTER_SLA_MS = 40.0
BRIDGE_SLA_MS = 250.0

ALLOWED_STATUSES = frozenset({"streaming", "reconnected", "archived"})


class VoiceProxySessionRequest(BaseModel):
    tts_provider: str = Field(default="r02-kokoro", min_length=1, max_length=64)
    stt_provider: str = Field(default="r10-whisper", min_length=1, max_length=64)
    vad_threshold: float = Field(default=0.5, ge=0.05, le=0.99)
    proxy_jitter_ms: float = Field(default=18.5, ge=0.0, le=5000.0)
    end_to_end_latency_ms: float = Field(default=180.0, ge=0.0, le=10000.0)
    ephemeral_audio_ram_only: bool = True
    ws_dropped: bool = False


class VoiceProxyUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class RealtimeVoiceProxyRepository:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._degraded_tenants: set[str] = set()
        self.circuit_breaker = SlidingWindowCircuitBreaker()
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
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
                    reconnect_token TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
                    created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL,
                    UNIQUE (tenant_id, idempotency_key)
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f66_tenant_tts
                    ON jervis_world_voice_proxy_f66
                    (tenant_id, tts_provider, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "tts_provider": row["tts_provider"],
            "stt_provider": row["stt_provider"],
            "vad_threshold": float(row["vad_threshold"]),
            "proxy_jitter_ms": float(row["proxy_jitter_ms"]),
            "end_to_end_latency_ms": float(row["end_to_end_latency_ms"]),
            "jitter_sla_met": bool(row["jitter_sla_met"]),
            "bridge_sla_met": bool(row["bridge_sla_met"]),
            "ephemeral_audio_ram_only": bool(row["ephemeral_audio_ram_only"]),
            "ws_dropped": bool(row["ws_dropped"]),
            "stateful_reconnect_used": bool(row["stateful_reconnect_used"]),
            "reconnect_token": row["reconnect_token"],
            "status": row["status"],
            "version": int(row["version"]),
            "payload": json.loads(row["payload_json"]),
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: VoiceProxySessionRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        if not payload.ephemeral_audio_ram_only:
            raise Batch01ValidationError("Ephemeral audio RAM policy violated")

        tts_provider = payload.tts_provider.strip()
        if not tts_provider:
            raise Batch01ValidationError("tts_provider must not be empty.")

        stt_provider = payload.stt_provider.strip()
        if not stt_provider:
            raise Batch01ValidationError("stt_provider must not be empty.")

        vad_threshold = float(payload.vad_threshold)
        proxy_jitter_ms = float(payload.proxy_jitter_ms)
        end_to_end_latency_ms = float(payload.end_to_end_latency_ms)
        ws_dropped = bool(payload.ws_dropped)

        jitter_sla_met = proxy_jitter_ms < JITTER_SLA_MS
        bridge_sla_met = end_to_end_latency_ms < BRIDGE_SLA_MS

        if ws_dropped:
            stateful_reconnect_used = True
            token_seed = f"{tenant_id}:{idempotency_key}:{tts_provider}:{stt_provider}"
            reconnect_token = (
                "wsrec_" + hashlib.sha256(token_seed.encode("utf-8")).hexdigest()[:16]
            )
            status = "reconnected"
        else:
            stateful_reconnect_used = False
            reconnect_token = ""
            status = "streaming"

        safe_payload = {
            "tts_provider": tts_provider,
            "stt_provider": stt_provider,
            "vad_threshold": vad_threshold,
            "proxy_jitter_ms": proxy_jitter_ms,
            "end_to_end_latency_ms": end_to_end_latency_ms,
            "jitter_sla_met": jitter_sla_met,
            "bridge_sla_met": bridge_sla_met,
            "ephemeral_audio_ram_only": True,
            "ws_dropped": ws_dropped,
            "stateful_reconnect_used": stateful_reconnect_used,
            "reconnect_token": reconnect_token,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f66_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{tts_provider}:{stt_provider}:"
                f"{proxy_jitter_ms}:{end_to_end_latency_ms}:{status}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_voice_proxy_f66 (
                    id, tenant_id, idempotency_key, tts_provider, stt_provider,
                    vad_threshold, proxy_jitter_ms, end_to_end_latency_ms,
                    jitter_sla_met, bridge_sla_met, ephemeral_audio_ram_only,
                    ws_dropped, stateful_reconnect_used, reconnect_token,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    tts_provider,
                    stt_provider,
                    vad_threshold,
                    proxy_jitter_ms,
                    end_to_end_latency_ms,
                    1 if jitter_sla_met else 0,
                    1 if bridge_sla_met else 0,
                    1,
                    1 if ws_dropped else 0,
                    1 if stateful_reconnect_used else 0,
                    reconnect_token,
                    status,
                    1,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: VoiceProxyUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{new_version}:{payload.status}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_voice_proxy_f66 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    record_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_voice_proxy_f66 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_voice_proxy_f66 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
