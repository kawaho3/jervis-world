"""R38-F41: Rust/FastAPI Ultra-Low-Latency Core (Part of #16).

Implements low-latency SSE proxy route profiles for OpenAI and Anthropic
streaming protocols with zero-payload prompt redaction, < 8ms p99 proxy
overhead SLA tracking, idempotency, optimistic locking, and audit checksums.
"""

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

FEATURE_ID = "R38-F41"
EVENT_TYPE_F41 = "com.kestrel.r38.rust_fastapi_ultra_low_latency_core.v1"
ALLOWED_PROTOCOLS = frozenset({"openai_sse", "anthropic_sse"})
ALLOWED_STATUSES = frozenset({"active", "degraded", "draining", "disabled"})
MAX_P99_PROXY_OVERHEAD_MS = 8.0


class LowLatencyRouteCreateRequest(BaseModel):
    """Create a low-latency SSE proxy route profile."""

    protocol: str = Field(..., min_length=3, max_length=32)
    upstream_model: str = Field(..., min_length=1, max_length=128)
    zero_payload_log: bool = True
    p99_proxy_overhead_ms: float = Field(default=3.2, ge=0.0, le=10000.0)
    sample_prompt: str | None = Field(default=None, max_length=65536)
    metadata: dict[str, Any] = Field(default_factory=dict)


class LowLatencyRouteUpdateRequest(BaseModel):
    """Optimistic-lock update for a low-latency SSE route profile."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)
    p99_proxy_overhead_ms: float | None = Field(default=None, ge=0.0, le=10000.0)


def redact_prompt_payload(
    *,
    payload_dict: dict[str, Any],
    zero_payload_log: bool,
) -> dict[str, Any]:
    """Build persisted payload, stripping raw sample_prompt if redacting."""
    persisted: dict[str, Any] = {
        "protocol": payload_dict["protocol"],
        "upstream_model": payload_dict["upstream_model"],
        "zero_payload_log": zero_payload_log,
        "metadata": payload_dict.get("metadata", {}),
    }
    raw_prompt = payload_dict.get("sample_prompt")
    if zero_payload_log:
        persisted["redacted"] = True
        if raw_prompt is not None:
            persisted["prompt_sha256"] = hashlib.sha256(
                raw_prompt.encode("utf-8")
            ).hexdigest()
    else:
        persisted["redacted"] = False
        if raw_prompt is not None:
            persisted["sample_prompt"] = raw_prompt
    return persisted


class LowLatencyCoreRepository:
    """SQLite WAL-backed repository for R38-F41 low-latency route profiles."""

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
                CREATE TABLE IF NOT EXISTS
                jervis_world_low_latency_routes_f41 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    upstream_model TEXT NOT NULL,
                    zero_payload_log INTEGER NOT NULL DEFAULT 1,
                    p99_proxy_overhead_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f41_tenant_updated
                    ON jervis_world_low_latency_routes_f41
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "protocol": row["protocol"],
            "upstream_model": row["upstream_model"],
            "zero_payload_log": bool(row["zero_payload_log"]),
            "p99_proxy_overhead_ms": row["p99_proxy_overhead_ms"],
            "sla_met": bool(row["sla_met"]),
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
        payload: LowLatencyRouteCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.protocol not in ALLOWED_PROTOCOLS:
            raise Batch01ValidationError(
                f"Unsupported protocol '{payload.protocol}'. "
                f"Allowed: {sorted(ALLOWED_PROTOCOLS)}."
            )

        payload_dict = payload.model_dump()
        canonical_input = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(canonical_input.encode("utf-8")).hexdigest()

        persisted_payload = redact_prompt_payload(
            payload_dict=payload_dict,
            zero_payload_log=payload.zero_payload_log,
        )
        persisted_json = canonical_json(persisted_payload)

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            status = "degraded" if degraded else "active"
            sla_met = (
                1 if payload.p99_proxy_overhead_ms < MAX_P99_PROXY_OVERHEAD_MS else 0
            )
            record_id = f"f41_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_low_latency_routes_f41 (
                    id, tenant_id, idempotency_key, protocol,
                    upstream_model, zero_payload_log, p99_proxy_overhead_ms,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.protocol,
                    payload.upstream_model,
                    1 if payload.zero_payload_log else 0,
                    payload.p99_proxy_overhead_ms,
                    sla_met,
                    status,
                    1,
                    persisted_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: LowLatencyRouteUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 WHERE id = ?",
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
            new_overhead = (
                payload.p99_proxy_overhead_ms
                if payload.p99_proxy_overhead_ms is not None
                else float(row["p99_proxy_overhead_ms"])
            )
            new_sla_met = 1 if new_overhead < MAX_P99_PROXY_OVERHEAD_MS else 0
            checksum_input = (
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}:{new_overhead}"
            )
            new_checksum = hashlib.sha256(checksum_input.encode("utf-8")).hexdigest()
            conn.execute(
                "UPDATE jervis_world_low_latency_routes_f41 "
                "SET status = ?, p99_proxy_overhead_ms = ?, sla_met = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_overhead,
                    new_sla_met,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_low_latency_routes_f41 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_low_latency_routes_f41 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_low_latency_routes_f41 WHERE id = ?",
                (item_id,),
            )
            return True
