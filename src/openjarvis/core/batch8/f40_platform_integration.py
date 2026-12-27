"""R38-F40: Final Platform Integration (P3: Kestrel Agentic OS).

Implements contracts.platform.sdk.p1_p8.v1 integration bindings with
participating repos (R03, R08, R11, R15, R38, R40), ReBAC zed_token
propagation, < 25ms event hop SLA, and < 500ms standalone fallback verification.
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

EVENT_TYPE_F40 = "com.kestrel.r38.final_platform_integration_p3_kestrel_agentic_os.v1"
ALLOWED_PLATFORMS = frozenset({"P3_KESTREL_AGENTIC_OS", "STANDALONE_L1"})
ALLOWED_REPOS = frozenset({"R03", "R08", "R11", "R15", "R38", "R40"})
MAX_EVENT_HOP_MS = 25.0
MAX_FALLBACK_MS = 500.0


class PlatformBindingCreateRequest(BaseModel):
    """Create a P3 Kestrel Agentic OS platform integration binding."""

    platform_id: str = Field(
        default="P3_KESTREL_AGENTIC_OS", min_length=3, max_length=64
    )
    participating_repos: list[str] = Field(..., min_length=1, max_length=10)
    zed_token: str = Field(..., min_length=8, max_length=256)
    event_hop_ms: float = Field(default=12.0, ge=0.0, le=5000.0)
    fallback_latency_ms: float = Field(default=120.0, ge=0.0, le=5000.0)
    standalone_verified: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class PlatformBindingUpdateRequest(BaseModel):
    """Optimistic-lock update for platform binding status."""

    expected_version: int = Field(..., ge=1)
    binding_status: str = Field(..., min_length=2, max_length=32)


class PlatformIntegrationRepository:
    """SQLite WAL-backed repository for R38-F40 platform integration bindings."""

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
                jervis_world_platform_integration_bindings_f40 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    platform_id TEXT NOT NULL,
                    participating_repos_json TEXT NOT NULL,
                    binding_status TEXT NOT NULL,
                    zed_token TEXT NOT NULL,
                    event_hop_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    fallback_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    standalone_verified INTEGER NOT NULL DEFAULT 1,
                    sla_met INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f40_tenant_updated
                    ON jervis_world_platform_integration_bindings_f40
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "platform_id": row["platform_id"],
            "participating_repos": json.loads(row["participating_repos_json"]),
            "binding_status": row["binding_status"],
            "zed_token": row["zed_token"],
            "event_hop_ms": row["event_hop_ms"],
            "fallback_latency_ms": row["fallback_latency_ms"],
            "standalone_verified": bool(row["standalone_verified"]),
            "sla_met": bool(row["sla_met"]),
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
        payload: PlatformBindingCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.platform_id not in ALLOWED_PLATFORMS:
            raise Batch01ValidationError(
                f"Unsupported platform_id '{payload.platform_id}'. "
                f"Allowed: {sorted(ALLOWED_PLATFORMS)}."
            )
        unknown_repos = sorted(set(payload.participating_repos) - ALLOWED_REPOS)
        if unknown_repos:
            raise Batch01ValidationError(
                f"Unknown participating repos: {unknown_repos}."
            )
        if "R38" not in payload.participating_repos:
            raise Batch01ValidationError(
                "participating_repos must include canonical owner 'R38'."
            )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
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
            status = "standalone_fallback" if degraded else "bound"
            sla_met = (
                1
                if (
                    payload.event_hop_ms < MAX_EVENT_HOP_MS
                    and payload.fallback_latency_ms < MAX_FALLBACK_MS
                    and payload.standalone_verified
                )
                else 0
            )
            record_id = f"f40_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_platform_integration_bindings_f40 (
                    id, tenant_id, idempotency_key, platform_id,
                    participating_repos_json, binding_status, zed_token,
                    event_hop_ms, fallback_latency_ms, standalone_verified,
                    sla_met, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.platform_id,
                    canonical_json(sorted(set(payload.participating_repos))),
                    status,
                    payload.zed_token,
                    payload.event_hop_ms,
                    payload.fallback_latency_ms,
                    1 if payload.standalone_verified else 0,
                    sla_met,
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
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: PlatformBindingUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"bound", "standalone_fallback", "detached"}
        if payload.binding_status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid binding_status '{payload.binding_status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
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
                f"{item_id}:{tenant_id}:{new_version}:{payload.binding_status}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_platform_integration_bindings_f40 "
                "SET binding_status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    payload.binding_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_platform_integration_bindings_f40 "
                "WHERE id = ?",
                (item_id,),
            )
            return True
