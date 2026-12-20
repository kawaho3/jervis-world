"""R38-F22: R11 CRDT Multiplayer Co-Editing & Presence.

Implements a deterministic Last-Writer-Wins (LWW) Element-Map CRDT with
per-client Lamport state vectors, commutative/associative/idempotent delta
merges, presence tracking, and < 40ms P95 propagation SLA checks.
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

EVENT_TYPE_F22 = "com.kestrel.r38.r11_crdt_multiplayer_co_editing_presence.v1"
MAX_PROPAGATION_P95_MS = 40.0


class CRDTOperation(BaseModel):
    """Single CRDT register write stamped with Lamport clock and client_id."""

    key: str = Field(..., min_length=1, max_length=120)
    value: Any
    lamport_ts: int = Field(..., ge=1)
    client_id: str = Field(..., min_length=1, max_length=80)


class CRDTSnapshotCreateRequest(BaseModel):
    """Create request persisting a CRDT state-vector delta snapshot."""

    document_id: str = Field(..., min_length=2, max_length=120)
    operations: list[CRDTOperation] = Field(..., min_length=1, max_length=200)
    active_editors: list[str] = Field(default_factory=list, max_length=100)
    propagation_p95_ms: float = Field(default=12.0, ge=0.0, le=60_000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CRDTSnapshotUpdateRequest(BaseModel):
    """Optimistic-lock delta merge or status update for a CRDT snapshot."""

    expected_version: int = Field(..., ge=1)
    delta_operations: list[CRDTOperation] | None = None
    active_editors: list[str] | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def merge_lww_crdt(
    existing_state: dict[str, dict[str, Any]],
    existing_vector: dict[str, int],
    operations: list[CRDTOperation],
) -> tuple[dict[str, dict[str, Any]], dict[str, int], str]:
    """Deterministically merge LWW operations using (lamport_ts, client_id) order.

    Commutative, associative, and idempotent regardless of delivery order.
    """
    state = {k: dict(v) for k, v in existing_state.items()}
    vector = dict(existing_vector)

    for op in operations:
        vector[op.client_id] = max(vector.get(op.client_id, 0), op.lamport_ts)
        cur = state.get(op.key)
        candidate_order = (op.lamport_ts, op.client_id)
        if cur is None or candidate_order > (
            int(cur["lamport_ts"]),
            str(cur["client_id"]),
        ):
            state[op.key] = {
                "value": op.value,
                "lamport_ts": op.lamport_ts,
                "client_id": op.client_id,
            }

    digest = hashlib.sha256(
        canonical_json({"state": state, "vector": vector}).encode("utf-8")
    ).hexdigest()
    return state, vector, digest


class CRDTCollabRepository:
    """SQLite WAL-backed repository for R38-F22 CRDT snapshots and presence."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_collab_crdt_snapshots_f22 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    state_vector_json TEXT NOT NULL,
                    merged_state_json TEXT NOT NULL,
                    active_editors_json TEXT NOT NULL,
                    propagation_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    sla_met INTEGER NOT NULL DEFAULT 1,
                    state_digest TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f22_tenant_updated
                    ON jervis_world_collab_crdt_snapshots_f22
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "document_id": row["document_id"],
            "state_vector": json.loads(row["state_vector_json"]),
            "merged_state": json.loads(row["merged_state_json"]),
            "active_editors": json.loads(row["active_editors_json"]),
            "propagation_p95_ms": row["propagation_p95_ms"],
            "sla_met": bool(row["sla_met"]),
            "state_digest": row["state_digest"],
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
        payload: CRDTSnapshotCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            merged_state, state_vector, state_digest = merge_lww_crdt(
                {}, {}, payload.operations
            )
            editors = sorted(
                set(payload.active_editors)
                | {op.client_id for op in payload.operations}
            )
            sla_met = 1 if payload.propagation_p95_ms < MAX_PROPAGATION_P95_MS else 0
            if sla_met == 0:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            record_id = f"f22_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{state_digest}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_collab_crdt_snapshots_f22 (
                    id, tenant_id, idempotency_key, document_id,
                    state_vector_json, merged_state_json, active_editors_json,
                    propagation_p95_ms, sla_met, state_digest, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.document_id,
                    canonical_json(state_vector),
                    canonical_json(merged_state),
                    canonical_json(editors),
                    payload.propagation_p95_ms,
                    sla_met,
                    state_digest,
                    "synced" if sla_met else "degraded",
                    1,
                    canonical_json(payload.metadata),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: CRDTSnapshotUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"synced", "degraded", "compacted", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 WHERE id = ?",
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

            cur_state = json.loads(row["merged_state_json"])
            cur_vector = json.loads(row["state_vector_json"])
            cur_editors = json.loads(row["active_editors_json"])
            if payload.delta_operations:
                cur_state, cur_vector, state_digest = merge_lww_crdt(
                    cur_state, cur_vector, payload.delta_operations
                )
                cur_editors = sorted(
                    set(cur_editors) | {op.client_id for op in payload.delta_operations}
                )
            else:
                state_digest = row["state_digest"]

            if payload.active_editors is not None:
                cur_editors = sorted(set(payload.active_editors))

            new_status = payload.status or row["status"]
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{state_digest}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_collab_crdt_snapshots_f22 "
                "SET state_vector_json = ?, merged_state_json = ?, "
                "active_editors_json = ?, state_digest = ?, status = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    canonical_json(cur_vector),
                    canonical_json(cur_state),
                    canonical_json(cur_editors),
                    state_digest,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_collab_crdt_snapshots_f22 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_collab_crdt_snapshots_f22 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_collab_crdt_snapshots_f22 WHERE id = ?",
                (item_id,),
            )
            return True
