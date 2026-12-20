"""R38-F43: Multi-LoRA Hot-Swap Adapter Plane (Part of #16).

Manages tenant-scoped LoRA adapters with rank and SHA-256 weight digest
validation, LRU pinning metadata, < 15ms hot-swap SLA evaluation, SQLite WAL
persistence, idempotency protection, optimistic locking, and circuit breaking.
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

EVENT_TYPE_F43 = "com.kestrel.r38.multi_lora_hot_swap_adapter_plane.v1"
ALLOWED_LORA_RANKS = frozenset({4, 8, 16, 32, 64, 128})
ALLOWED_STATUSES = frozenset({"active", "warm", "evicted", "degraded_fallback"})
MAX_SWAP_LATENCY_MS = 15.0
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_lora_rank(lora_rank: int) -> None:
    """Validate that LoRA rank belongs to the supported power-of-two set."""
    if isinstance(lora_rank, bool) or lora_rank not in ALLOWED_LORA_RANKS:
        raise Batch01ValidationError(
            f"Unsupported lora_rank '{lora_rank}'. "
            f"Allowed: {sorted(ALLOWED_LORA_RANKS)}."
        )


def validate_weights_sha256(weights_sha256: str) -> None:
    """Validate that weights_sha256 is a 64-char lowercase hex SHA-256 digest."""
    if not isinstance(weights_sha256, str) or not _SHA256_HEX_RE.fullmatch(
        weights_sha256
    ):
        raise Batch01ValidationError(
            "weights_sha256 must be a valid 64-character lowercase hex SHA-256 digest."
        )


def evaluate_swap_sla(swap_latency_ms: float) -> bool:
    """Evaluate the Issue #16 hot-swap KPI: swap_latency_ms < 15.0ms."""
    return swap_latency_ms < MAX_SWAP_LATENCY_MS


class LoRAAdapterCreateRequest(BaseModel):
    """Register a LoRA adapter for hot-swap execution."""

    base_model: str = Field(..., min_length=1, max_length=128)
    adapter_name: str = Field(..., min_length=1, max_length=128)
    lora_rank: int
    weights_sha256: str
    lru_pinned: bool = False
    swap_latency_ms: float = Field(default=6.5, ge=0.0, le=5000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class LoRAAdapterUpdateRequest(BaseModel):
    """Optimistic-lock update for a registered LoRA adapter."""

    expected_version: int = Field(..., ge=1)
    lru_pinned: bool | None = None
    swap_latency_ms: float | None = Field(default=None, ge=0.0, le=5000.0)
    status: str | None = None


class MultiLoRAPlaneRepository:
    """SQLite WAL-backed repository for R38-F43 multi-LoRA adapters."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_multi_lora_adapters_f43 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    base_model TEXT NOT NULL,
                    adapter_name TEXT NOT NULL,
                    lora_rank INTEGER NOT NULL,
                    weights_sha256 TEXT NOT NULL,
                    lru_pinned INTEGER NOT NULL DEFAULT 0,
                    swap_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f43_tenant_updated
                    ON jervis_world_multi_lora_adapters_f43 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "base_model": row["base_model"],
            "adapter_name": row["adapter_name"],
            "lora_rank": int(row["lora_rank"]),
            "weights_sha256": row["weights_sha256"],
            "lru_pinned": bool(row["lru_pinned"]),
            "swap_latency_ms": float(row["swap_latency_ms"]),
            "sla_met": bool(row["sla_met"]),
            "status": row["status"],
            "version": int(row["version"]),
            "payload": json.loads(row["payload_json"]),
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: LoRAAdapterCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        validate_lora_rank(payload.lora_rank)
        validate_weights_sha256(payload.weights_sha256)

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 "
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
                status = "degraded_fallback"
            else:
                self._degraded_tenants.discard(tenant_id)
                status = "active"

            sla_met = 1 if evaluate_swap_sla(payload.swap_latency_ms) else 0
            record_id = f"f43_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_multi_lora_adapters_f43 (
                    id, tenant_id, idempotency_key, base_model, adapter_name,
                    lora_rank, weights_sha256, lru_pinned, swap_latency_ms,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.base_model,
                    payload.adapter_name,
                    payload.lora_rank,
                    payload.weights_sha256,
                    1 if payload.lru_pinned else 0,
                    payload.swap_latency_ms,
                    sla_met,
                    status,
                    1,
                    canonical_json({"metadata": payload.metadata}),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: LoRAAdapterUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                raise PermissionError("Cross-tenant update denied")
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )

            new_lru_pinned = (
                int(payload.lru_pinned)
                if payload.lru_pinned is not None
                else int(row["lru_pinned"])
            )
            new_latency = (
                payload.swap_latency_ms
                if payload.swap_latency_ms is not None
                else float(row["swap_latency_ms"])
            )
            new_sla_met = 1 if evaluate_swap_sla(new_latency) else 0
            new_status = (
                payload.status if payload.status is not None else str(row["status"])
            )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}:"
                f"{new_lru_pinned}:{new_latency}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_multi_lora_adapters_f43 "
                "SET lru_pinned = ?, swap_latency_ms = ?, sla_met = ?, "
                "status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    new_lru_pinned,
                    new_latency,
                    new_sla_met,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_multi_lora_adapters_f43 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_multi_lora_adapters_f43 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_multi_lora_adapters_f43 WHERE id = ?",
                (item_id,),
            )
            return True
