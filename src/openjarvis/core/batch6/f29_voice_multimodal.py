"""R38-F29: R02 Multilingual TTS & R10 Voice Command Mode.

Implements deterministic VAD frame segmentation, BCP-47 language validation,
streaming PCM/Opus chunk sizing, SHA-256 transcript hashing, and < 220ms
time-to-first-audio (TTFA) SLA tracking with SQLite WAL persistence.
"""

from __future__ import annotations

import hashlib
import json
import re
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

EVENT_TYPE_F29 = "com.kestrel.r38.r02_multilingual_tts_r10_voice_command_mode.v1"
MAX_TTFA_SLA_MS = 220.0
ALLOWED_MODES = frozenset({"tts", "voice_command", "duplex"})
ALLOWED_CODECS = frozenset({"pcm_16k", "opus_24k", "opus_48k"})
ALLOWED_STATUSES = frozenset({"active", "completed", "interrupted", "archived"})
BCP47_PATTERN = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$")
CHUNK_BYTES = 64


class VoiceSessionCreateRequest(BaseModel):
    """Create request evaluating and persisting a voice/TTS session."""

    mode: str = Field(default="tts")
    language_code: str = Field(default="en-US")
    audio_codec: str = Field(default="opus_24k")
    text_or_transcript: str = Field(..., min_length=1, max_length=16_000)
    energy_frames: list[float] = Field(default_factory=list, max_length=4096)
    vad_threshold: float = Field(default=0.5)
    ttfa_ms: float = Field(default=120.0, ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class VoiceSessionUpdateRequest(BaseModel):
    """Optimistic-lock session update."""

    expected_version: int = Field(..., ge=1)
    mode: str | None = None
    audio_codec: str | None = None
    vad_threshold: float | None = None
    energy_frames: list[float] | None = None
    text_or_transcript: str | None = None
    ttfa_ms: float | None = Field(default=None, ge=0.0)
    status: str | None = None


def validate_session_params(
    *,
    mode: str,
    language_code: str,
    audio_codec: str,
    vad_threshold: float,
) -> tuple[str, str, str]:
    """Validate mode, BCP-47 language code, audio codec, and VAD threshold."""
    norm_mode = mode.strip().lower()
    if norm_mode not in ALLOWED_MODES:
        raise Batch01ValidationError(
            f"Invalid mode '{mode}'. Allowed: {sorted(ALLOWED_MODES)}."
        )
    norm_lang = language_code.strip()
    if not norm_lang or not BCP47_PATTERN.match(norm_lang):
        raise Batch01ValidationError(f"Invalid BCP-47 language_code '{language_code}'.")
    norm_codec = audio_codec.strip().lower()
    if norm_codec not in ALLOWED_CODECS:
        raise Batch01ValidationError(
            f"Invalid audio_codec '{audio_codec}'. Allowed: {sorted(ALLOWED_CODECS)}."
        )
    if not (0.0 < vad_threshold < 1.0):
        raise Batch01ValidationError(
            f"vad_threshold must be strictly in (0.0, 1.0), got {vad_threshold}."
        )
    return norm_mode, norm_lang, norm_codec


def analyze_vad_frames(
    energy_frames: list[float],
    vad_threshold: float,
) -> int:
    """Count contiguous speech segments where frame >= vad_threshold."""
    if not (0.0 < vad_threshold < 1.0):
        raise Batch01ValidationError(
            f"vad_threshold must be strictly in (0.0, 1.0), got {vad_threshold}."
        )
    segments = 0
    in_speech = False
    for idx, frame in enumerate(energy_frames):
        if not (0.0 <= frame <= 1.0):
            raise Batch01ValidationError(
                f"energy_frames[{idx}] must be in [0.0, 1.0], got {frame}."
            )
        if frame >= vad_threshold:
            if not in_speech:
                segments += 1
                in_speech = True
        else:
            in_speech = False
    return segments


def compute_audio_metrics(
    *,
    text_or_transcript: str,
    energy_frames: list[float],
    vad_threshold: float,
    ttfa_ms: float,
) -> dict[str, Any]:
    """Compute deterministic VAD segments, chunk count, SHA-256, and SLA flag."""
    encoded = text_or_transcript.encode("utf-8")
    transcript_sha256 = hashlib.sha256(encoded).hexdigest()
    chunk_count = max(1, (len(encoded) + CHUNK_BYTES - 1) // CHUNK_BYTES)
    vad_speech_segments = analyze_vad_frames(energy_frames, vad_threshold)
    sla_met = ttfa_ms < MAX_TTFA_SLA_MS
    return {
        "vad_speech_segments": vad_speech_segments,
        "chunk_count": chunk_count,
        "transcript_sha256": transcript_sha256,
        "sla_met": sla_met,
    }


class VoiceMultimodalRepository:
    """SQLite WAL-backed repository for R38-F29 voice/TTS sessions."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_audio_media_sessions_f29 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    language_code TEXT NOT NULL,
                    audio_codec TEXT NOT NULL,
                    vad_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.5,
                    vad_speech_segments INTEGER NOT NULL DEFAULT 1,
                    chunk_count INTEGER NOT NULL DEFAULT 1,
                    ttfa_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    sla_met INTEGER NOT NULL DEFAULT 1,
                    transcript_sha256 TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f29_tenant_updated
                    ON jervis_world_audio_media_sessions_f29
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "mode": row["mode"],
            "language_code": row["language_code"],
            "audio_codec": row["audio_codec"],
            "vad_threshold": row["vad_threshold"],
            "vad_speech_segments": row["vad_speech_segments"],
            "chunk_count": row["chunk_count"],
            "ttfa_ms": row["ttfa_ms"],
            "sla_met": bool(row["sla_met"]),
            "transcript_sha256": row["transcript_sha256"],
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
        payload: VoiceSessionCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        norm_mode, norm_lang, norm_codec = validate_session_params(
            mode=payload.mode,
            language_code=payload.language_code,
            audio_codec=payload.audio_codec,
            vad_threshold=payload.vad_threshold,
        )
        metrics = compute_audio_metrics(
            text_or_transcript=payload.text_or_transcript,
            energy_frames=payload.energy_frames,
            vad_threshold=payload.vad_threshold,
            ttfa_ms=payload.ttfa_ms,
        )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f29_{uuid.uuid4().hex[:16]}"
            checksum_input = (
                f"{record_id}:{tenant_id}:{norm_mode}:{norm_codec}:"
                f"{metrics['transcript_sha256']}"
            )
            audit_checksum = hashlib.sha256(checksum_input.encode("utf-8")).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_audio_media_sessions_f29 (
                    id, tenant_id, idempotency_key, mode, language_code,
                    audio_codec, vad_threshold, vad_speech_segments,
                    chunk_count, ttfa_ms, sla_met, transcript_sha256,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    norm_mode,
                    norm_lang,
                    norm_codec,
                    payload.vad_threshold,
                    metrics["vad_speech_segments"],
                    metrics["chunk_count"],
                    payload.ttfa_ms,
                    1 if metrics["sla_met"] else 0,
                    metrics["transcript_sha256"],
                    "active",
                    1,
                    canonical_json(
                        {
                            "text_or_transcript": payload.text_or_transcript,
                            "energy_frames": payload.energy_frames,
                            "metadata": payload.metadata,
                        }
                    ),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: VoiceSessionUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 WHERE id = ?",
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

            stored = json.loads(row["payload_json"])
            new_mode = payload.mode if payload.mode is not None else row["mode"]
            new_codec = (
                payload.audio_codec
                if payload.audio_codec is not None
                else row["audio_codec"]
            )
            new_threshold = (
                payload.vad_threshold
                if payload.vad_threshold is not None
                else float(row["vad_threshold"])
            )
            new_text = (
                payload.text_or_transcript
                if payload.text_or_transcript is not None
                else stored.get("text_or_transcript", "")
            )
            new_frames = (
                payload.energy_frames
                if payload.energy_frames is not None
                else stored.get("energy_frames", [])
            )
            new_ttfa = (
                payload.ttfa_ms
                if payload.ttfa_ms is not None
                else float(row["ttfa_ms"])
            )
            norm_mode, norm_lang, norm_codec = validate_session_params(
                mode=new_mode,
                language_code=row["language_code"],
                audio_codec=new_codec,
                vad_threshold=new_threshold,
            )
            metrics = compute_audio_metrics(
                text_or_transcript=new_text,
                energy_frames=new_frames,
                vad_threshold=new_threshold,
                ttfa_ms=new_ttfa,
            )
            new_status = payload.status or row["status"]
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{norm_codec}:"
                f"{metrics['transcript_sha256']}".encode("utf-8")
            ).hexdigest()
            new_payload_json = canonical_json(
                {
                    "text_or_transcript": new_text,
                    "energy_frames": new_frames,
                    "metadata": stored.get("metadata", {}),
                }
            )

            conn.execute(
                "UPDATE jervis_world_audio_media_sessions_f29 "
                "SET mode = ?, language_code = ?, audio_codec = ?, "
                "vad_threshold = ?, vad_speech_segments = ?, chunk_count = ?, "
                "ttfa_ms = ?, sla_met = ?, transcript_sha256 = ?, "
                "status = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    norm_mode,
                    norm_lang,
                    norm_codec,
                    new_threshold,
                    metrics["vad_speech_segments"],
                    metrics["chunk_count"],
                    new_ttfa,
                    1 if metrics["sla_met"] else 0,
                    metrics["transcript_sha256"],
                    new_status,
                    new_version,
                    new_payload_json,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_audio_media_sessions_f29 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_audio_media_sessions_f29 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_audio_media_sessions_f29 WHERE id = ?",
                (item_id,),
            )
            return True
