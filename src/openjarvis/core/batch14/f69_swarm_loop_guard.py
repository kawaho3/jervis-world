"""R38-F69: Per-Agent Swarm Loop & Recursion Guard."""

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

EVENT_TYPE_F69 = "com.kestrel.r38.per_agent_swarm_loop_recursion_guard.v1"
_ALLOWED_STATUSES = frozenset({"healthy", "warning", "terminated", "archived"})


class SwarmLoopGuardRequest(BaseModel):
    trace_id: str = Field(..., min_length=2, max_length=128)
    agent_id: str = Field(..., min_length=2, max_length=128)
    tool_name: str = Field(..., min_length=2, max_length=128)
    tool_args: dict[str, Any] = Field(default_factory=dict)
    current_depth: int = Field(..., ge=0, le=1000)
    max_depth: int = Field(default=8, ge=1, le=256)
    steps_used: int = Field(..., ge=0, le=10000)
    step_budget: int = Field(default=32, ge=1, le=5000)
    repeated_cycle_count: int = Field(default=0, ge=0, le=1000)


class SwarmLoopGuardUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SwarmLoopGuardRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_swarm_loop_guard_f69 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    cycle_hash TEXT NOT NULL,
                    current_depth INTEGER NOT NULL,
                    max_depth INTEGER NOT NULL,
                    steps_used INTEGER NOT NULL,
                    step_budget INTEGER NOT NULL,
                    repeated_cycle_count INTEGER NOT NULL,
                    warning_issued INTEGER NOT NULL DEFAULT 0,
                    terminated INTEGER NOT NULL DEFAULT 0,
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
                CREATE INDEX IF NOT EXISTS idx_f69_tenant_trace
                    ON jervis_world_swarm_loop_guard_f69
                    (tenant_id, trace_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "trace_id": row["trace_id"],
            "agent_id": row["agent_id"],
            "tool_name": row["tool_name"],
            "cycle_hash": row["cycle_hash"],
            "current_depth": row["current_depth"],
            "max_depth": row["max_depth"],
            "steps_used": row["steps_used"],
            "step_budget": row["step_budget"],
            "repeated_cycle_count": row["repeated_cycle_count"],
            "warning_issued": bool(row["warning_issued"]),
            "terminated": bool(row["terminated"]),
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
        payload: SwarmLoopGuardRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        cycle_hash = hashlib.sha256(
            canonical_json(
                {
                    "agent_id": payload.agent_id.strip(),
                    "tool_name": payload.tool_name.strip(),
                    "tool_args": payload.tool_args,
                }
            ).encode("utf-8")
        ).hexdigest()

        hard_stop = (
            payload.repeated_cycle_count >= 2
            or payload.current_depth > payload.max_depth
            or payload.steps_used > payload.step_budget
        )
        soft_warn = not hard_stop and (
            payload.repeated_cycle_count == 1
            or payload.current_depth == payload.max_depth
            or payload.steps_used == payload.step_budget
        )
        if hard_stop:
            status = "terminated"
        elif soft_warn:
            status = "warning"
        else:
            status = "healthy"

        safe_payload = {
            "trace_id": payload.trace_id.strip(),
            "agent_id": payload.agent_id.strip(),
            "tool_name": payload.tool_name.strip(),
            "cycle_hash": cycle_hash,
            "current_depth": payload.current_depth,
            "max_depth": payload.max_depth,
            "steps_used": payload.steps_used,
            "step_budget": payload.step_budget,
            "repeated_cycle_count": payload.repeated_cycle_count,
            "warning_issued": soft_warn or hard_stop,
            "terminated": hard_stop,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_swarm_loop_guard_f69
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
            rec_id = f"f69_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_swarm_loop_guard_f69 (
                    id, tenant_id, idempotency_key, trace_id, agent_id,
                    tool_name, cycle_hash, current_depth, max_depth,
                    steps_used, step_budget, repeated_cycle_count,
                    warning_issued, terminated, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.trace_id.strip(),
                    payload.agent_id.strip(),
                    payload.tool_name.strip(),
                    cycle_hash,
                    payload.current_depth,
                    payload.max_depth,
                    payload.steps_used,
                    payload.step_budget,
                    payload.repeated_cycle_count,
                    1 if (soft_warn or hard_stop) else 0,
                    1 if hard_stop else 0,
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
                "SELECT * FROM jervis_world_swarm_loop_guard_f69 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_swarm_loop_guard_f69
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
                SELECT * FROM jervis_world_swarm_loop_guard_f69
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
        payload: SwarmLoopGuardUpdateRequest,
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
                SELECT * FROM jervis_world_swarm_loop_guard_f69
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
                UPDATE jervis_world_swarm_loop_guard_f69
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
                "SELECT * FROM jervis_world_swarm_loop_guard_f69 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_swarm_loop_guard_f69
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
