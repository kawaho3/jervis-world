"""R38-F58: Provider Circuit Breaker & Auto-Failover."""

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

EVENT_TYPE_F58 = "com.kestrel.r38.provider_circuit_breaker_auto_failover.v1"
_FAILOVER_STATUS_CODES = frozenset({429, 500, 502, 503, 504, 529})
_ERROR_RATE_THRESHOLD_PCT = 5.0
_EWMA_TTFT_THRESHOLD_MS = 2000.0
_EWMA_ALPHA = 0.3
_ALLOWED_STATUSES = frozenset({"healthy", "failed_over", "archived"})


class ProviderFailoverRequest(BaseModel):
    primary_provider: str = Field(..., min_length=1, max_length=64)
    fallback_provider: str = Field(..., min_length=1, max_length=64)
    observed_ttft_ms: float = Field(..., ge=0.0)
    prior_ewma_ttft_ms: float = Field(default=300.0, ge=0.0)
    error_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    http_status_code: int = Field(default=200, ge=100, le=599)
    required_context_tokens: int = Field(default=8192, ge=1, le=2_000_000)
    fallback_context_window: int = Field(default=128_000, ge=1, le=2_000_000)


class ProviderFailoverUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ProviderCircuitFailoverRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_provider_failover_f58 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    primary_provider TEXT NOT NULL,
                    fallback_provider TEXT NOT NULL,
                    ewma_ttft_ms DOUBLE PRECISION NOT NULL,
                    error_rate_pct DOUBLE PRECISION NOT NULL,
                    http_status_code INTEGER NOT NULL,
                    required_context_tokens INTEGER NOT NULL,
                    fallback_context_window INTEGER NOT NULL,
                    active_provider TEXT NOT NULL,
                    failover_triggered INTEGER NOT NULL,
                    failover_switch_ms DOUBLE PRECISION NOT NULL,
                    breaker_state TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f58_tenant_provider
                    ON jervis_world_provider_failover_f58
                    (tenant_id, primary_provider, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "primary_provider": row["primary_provider"],
            "fallback_provider": row["fallback_provider"],
            "ewma_ttft_ms": row["ewma_ttft_ms"],
            "error_rate_pct": row["error_rate_pct"],
            "http_status_code": row["http_status_code"],
            "required_context_tokens": row["required_context_tokens"],
            "fallback_context_window": row["fallback_context_window"],
            "active_provider": row["active_provider"],
            "failover_triggered": bool(row["failover_triggered"]),
            "failover_switch_ms": row["failover_switch_ms"],
            "breaker_state": row["breaker_state"],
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
        payload: ProviderFailoverRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        primary = payload.primary_provider.strip().lower()
        fallback = payload.fallback_provider.strip().lower()
        if not primary or not fallback:
            raise Batch01ValidationError(
                "primary_provider and fallback_provider must not be empty."
            )
        if primary == fallback:
            raise Batch01ValidationError(
                "primary_provider and fallback_provider must be distinct."
            )
        if payload.fallback_context_window < payload.required_context_tokens:
            raise Batch01ValidationError(
                "Context mismatch: fallback_context_window below "
                "required_context_tokens"
            )

        ewma_ttft_ms = round(
            _EWMA_ALPHA * payload.observed_ttft_ms
            + (1.0 - _EWMA_ALPHA) * payload.prior_ewma_ttft_ms,
            2,
        )
        should_failover = (
            payload.http_status_code in _FAILOVER_STATUS_CODES
            or payload.error_rate_pct >= _ERROR_RATE_THRESHOLD_PCT
            or ewma_ttft_ms > _EWMA_TTFT_THRESHOLD_MS
        )

        safe_payload = {
            "primary_provider": primary,
            "fallback_provider": fallback,
            "observed_ttft_ms": payload.observed_ttft_ms,
            "prior_ewma_ttft_ms": payload.prior_ewma_ttft_ms,
            "ewma_ttft_ms": ewma_ttft_ms,
            "error_rate_pct": payload.error_rate_pct,
            "http_status_code": payload.http_status_code,
            "required_context_tokens": payload.required_context_tokens,
            "fallback_context_window": payload.fallback_context_window,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            switch_start = time.perf_counter()
            if should_failover:
                breaker_state = "open"
                failover_triggered = 1
                active_provider = fallback
                status = "failed_over"
                self.circuit_breaker.record_failure(tenant_id)
                self._degraded_tenants.add(tenant_id)
            else:
                breaker_state = "closed"
                failover_triggered = 0
                active_provider = primary
                status = "healthy"
                self.circuit_breaker.record_success(tenant_id)
                self._degraded_tenants.discard(tenant_id)
            failover_switch_ms = round((time.perf_counter() - switch_start) * 1000.0, 4)

            record_id = f"f58_{uuid.uuid4().hex[:16]}"
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{primary}:{fallback}:"
                f"{active_provider}:{breaker_state}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_provider_failover_f58 (
                    id, tenant_id, idempotency_key, primary_provider,
                    fallback_provider, ewma_ttft_ms, error_rate_pct,
                    http_status_code, required_context_tokens,
                    fallback_context_window, active_provider,
                    failover_triggered, failover_switch_ms, breaker_state,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    primary,
                    fallback,
                    ewma_ttft_ms,
                    payload.error_rate_pct,
                    payload.http_status_code,
                    payload.required_context_tokens,
                    payload.fallback_context_window,
                    active_provider,
                    failover_triggered,
                    failover_switch_ms,
                    breaker_state,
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
                "SELECT * FROM jervis_world_provider_failover_f58 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(
        self,
        item_id: str,
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            if tenant_id is None:
                row = conn.execute(
                    "SELECT * FROM jervis_world_provider_failover_f58 WHERE id = ?",
                    (item_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM jervis_world_provider_failover_f58 "
                    "WHERE id = ? AND tenant_id = ?",
                    (item_id, tenant_id),
                ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ProviderFailoverUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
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
                "UPDATE jervis_world_provider_failover_f58 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return cursor.rowcount > 0
