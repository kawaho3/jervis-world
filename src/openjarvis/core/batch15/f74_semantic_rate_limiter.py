"""R38-F74: Semantic Rate-Limiter (Token + Concurrency)."""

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

EVENT_TYPE_F74 = "com.kestrel.r38.semantic_rate_limiter_token_concurrency.v1"
_ALLOWED_STATUSES = frozenset({"admitted", "throttled", "refunded", "archived"})


class SemanticRateLimitRequest(BaseModel):
    model_tier: str = Field(..., min_length=2, max_length=64)
    tpm_limit: int = Field(..., ge=1000, le=100_000_000)
    requested_tokens: int = Field(..., ge=1, le=100_000_000)
    active_streams: int = Field(..., ge=0, le=10_000)
    max_concurrent_streams: int = Field(default=16, ge=1, le=10_000)
    stream_aborted: bool = False
    unused_tokens: int = Field(default=0, ge=0, le=100_000_000)


class SemanticRateLimitUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SemanticRateLimiterRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_semantic_ratelimit_f74 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    model_tier TEXT NOT NULL,
                    tpm_limit INTEGER NOT NULL,
                    requested_tokens INTEGER NOT NULL,
                    net_charged_tokens INTEGER NOT NULL,
                    refunded_tokens INTEGER NOT NULL DEFAULT 0,
                    active_streams INTEGER NOT NULL,
                    max_concurrent_streams INTEGER NOT NULL,
                    check_latency_ms DOUBLE PRECISION NOT NULL,
                    check_sla_met INTEGER NOT NULL DEFAULT 1,
                    allowed INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f74_tenant_tier
                    ON jervis_world_semantic_ratelimit_f74
                    (tenant_id, model_tier, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "model_tier": row["model_tier"],
            "tpm_limit": row["tpm_limit"],
            "requested_tokens": row["requested_tokens"],
            "net_charged_tokens": row["net_charged_tokens"],
            "refunded_tokens": row["refunded_tokens"],
            "active_streams": row["active_streams"],
            "max_concurrent_streams": row["max_concurrent_streams"],
            "check_latency_ms": row["check_latency_ms"],
            "check_sla_met": bool(row["check_sla_met"]),
            "allowed": bool(row["allowed"]),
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
        payload: SemanticRateLimitRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.unused_tokens > payload.requested_tokens:
            raise Batch01ValidationError(
                "unused_tokens cannot exceed requested_tokens."
            )

        t0 = time.perf_counter()
        within_tpm = payload.requested_tokens <= payload.tpm_limit
        within_concurrency = payload.active_streams <= payload.max_concurrent_streams
        allowed = within_tpm and within_concurrency
        refunded_tokens = (
            payload.unused_tokens if (payload.stream_aborted and allowed) else 0
        )
        net_charged = (
            max(0, payload.requested_tokens - refunded_tokens) if allowed else 0
        )
        check_latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        check_sla_met = check_latency_ms < 3.0

        if not allowed:
            status = "throttled"
        elif payload.stream_aborted and refunded_tokens > 0:
            status = "refunded"
        else:
            status = "admitted"

        safe_payload = {
            "model_tier": payload.model_tier.strip(),
            "tpm_limit": payload.tpm_limit,
            "requested_tokens": payload.requested_tokens,
            "net_charged_tokens": net_charged,
            "refunded_tokens": refunded_tokens,
            "active_streams": payload.active_streams,
            "max_concurrent_streams": payload.max_concurrent_streams,
            "allowed": allowed,
            "stream_aborted": payload.stream_aborted,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_semantic_ratelimit_f74
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            now = time.time()
            rec_id = f"f74_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_semantic_ratelimit_f74 (
                    id, tenant_id, idempotency_key, model_tier, tpm_limit,
                    requested_tokens, net_charged_tokens, refunded_tokens,
                    active_streams, max_concurrent_streams, check_latency_ms,
                    check_sla_met, allowed, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.model_tier.strip(),
                    payload.tpm_limit,
                    payload.requested_tokens,
                    net_charged,
                    refunded_tokens,
                    payload.active_streams,
                    payload.max_concurrent_streams,
                    check_latency_ms,
                    1 if check_sla_met else 0,
                    1 if allowed else 0,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_semantic_ratelimit_f74 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_semantic_ratelimit_f74
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(
        self, tenant_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_semantic_ratelimit_f74
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, clamped),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        tenant_id: str,
        record_id: str,
        payload: SemanticRateLimitUpdateRequest,
    ) -> dict[str, Any] | None:
        new_status = payload.status.strip().lower()
        if new_status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_semantic_ratelimit_f74
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
            if row is None:
                return None
            if row["version"] != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"current {row['version']}."
                )
            now = time.time()
            next_version = row["version"] + 1
            new_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{row['payload_hash']}:{new_status}:{next_version}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                """
                UPDATE jervis_world_semantic_ratelimit_f74
                SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_status,
                    next_version,
                    new_checksum,
                    now,
                    tenant_id,
                    record_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_semantic_ratelimit_f74 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_semantic_ratelimit_f74
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
