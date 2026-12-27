"""R38-F55: Multimodal Vision/Audio/PDF Normalize."""

from __future__ import annotations

import hashlib
import json
import math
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

EVENT_TYPE_F55 = "com.kestrel.r38.multimodal_vision_audio_pdf_normalize.v1"
_MAX_CHUNK_BYTES = 4 * 1024 * 1024
_ALLOWED_MODALITIES = {
    "vision": ("R17", "qwen3-vl-4b-fp8"),
    "audio": ("R10", "whisper-v3-turbo-int8"),
    "tts": ("R02", "kokoro-82m-onnx"),
    "pdf": ("R34", "qwen3-vl-doc-4b"),
}
_ALLOWED_STATUSES = frozenset({"normalized", "chunked", "archived"})


class MultimodalNormalizeRequest(BaseModel):
    modality: str = Field(..., min_length=3, max_length=16)
    source_mime: str = Field(..., min_length=3, max_length=64)
    size_bytes: int = Field(..., ge=1, le=200_000_000)
    media_sample_text: str = Field(
        default="binary-stream", min_length=1, max_length=4096
    )


class MultimodalUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class MultimodalNormalizerRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_multimodal_jobs_f55 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    modality TEXT NOT NULL,
                    source_mime TEXT NOT NULL,
                    media_sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    selected_vlm TEXT NOT NULL,
                    target_adapter TEXT NOT NULL,
                    temp_purged INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f55_tenant_modality
                    ON jervis_world_multimodal_jobs_f55
                    (tenant_id, modality, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "modality": row["modality"],
            "source_mime": row["source_mime"],
            "media_sha256": row["media_sha256"],
            "size_bytes": row["size_bytes"],
            "chunk_count": row["chunk_count"],
            "selected_vlm": row["selected_vlm"],
            "target_adapter": row["target_adapter"],
            "temp_purged": bool(row["temp_purged"]),
            "status": row["status"],
            "version": row["version"],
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
        payload: MultimodalNormalizeRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        mod = payload.modality.lower().strip()
        if mod not in _ALLOWED_MODALITIES:
            raise Batch01ValidationError(
                f"Unsupported modality '{payload.modality}'. "
                f"Allowed: {sorted(_ALLOWED_MODALITIES)}."
            )
        target_adapter, selected_vlm = _ALLOWED_MODALITIES[mod]
        chunk_count = max(1, math.ceil(payload.size_bytes / _MAX_CHUNK_BYTES))
        media_sha256 = hashlib.sha256(
            payload.media_sample_text.encode("utf-8")
        ).hexdigest()

        safe_payload = {
            "modality": mod,
            "source_mime": payload.source_mime,
            "size_bytes": payload.size_bytes,
            "media_sha256": media_sha256,
            "chunk_count": chunk_count,
            "selected_vlm": selected_vlm,
            "target_adapter": target_adapter,
            "temp_purged": True,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_multimodal_jobs_f55 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f55_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{mod}:{media_sha256}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()
            status = "chunked" if chunk_count > 1 else "normalized"

            conn.execute(
                """
                INSERT INTO jervis_world_multimodal_jobs_f55 (
                    id, tenant_id, idempotency_key, modality, source_mime,
                    media_sha256, size_bytes, chunk_count, selected_vlm,
                    target_adapter, temp_purged, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    mod,
                    payload.source_mime,
                    media_sha256,
                    payload.size_bytes,
                    chunk_count,
                    selected_vlm,
                    target_adapter,
                    1,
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
                "SELECT * FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_multimodal_jobs_f55 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self, *, item_id: str, tenant_id: str, payload: MultimodalUpdateRequest
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                raise PermissionError("Cross-tenant update denied")
            if row["version"] != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_multimodal_jobs_f55 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_multimodal_jobs_f55 WHERE id = ?",
                (item_id,),
            )
            return True
