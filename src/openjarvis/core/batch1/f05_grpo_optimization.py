"""R38-F05: GRPO / RL Continuous Agent Optimization with Kahn DAG Validation."""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F05 = "com.kestrel.r38.grpo_rl_continuous_agent_optimization.v1"
ENTITY_F05 = "jervis_world_core_f05_state_f05"

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F05} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    dag_json TEXT NOT NULL,
    reward_score DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f05_tenant_updated
    ON {ENTITY_F05} (tenant_id, updated_at);
"""


class DAGCycleError(Exception):
    """Raised when Kahn topological sort detects a cycle in optimization DAG."""


class OptimizationNode(BaseModel):
    """Single node in a GRPO optimization workflow DAG."""

    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=64)
    depends_on: list[str] = Field(default_factory=list)
    weight: float = Field(default=1.0, ge=0.0, le=10.0)


class GRPOOptimizeCreateRequest(BaseModel):
    """Create a GRPO continuous optimization run."""

    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(min_length=1, max_length=128)
    nodes: list[OptimizationNode] = Field(min_length=1, max_length=64)
    baseline_reward: float = Field(default=0.5, ge=0.0, le=1.0)
    kl_penalty: float = Field(default=0.04, ge=0.0, le=1.0)


class GRPOOptimizeUpdateRequest(BaseModel):
    """Optimistic-lock update for a GRPO run."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["QUEUED", "RUNNING", "CONVERGED", "ROLLED_BACK"]
    reward_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)


def validate_kahn_dag(nodes: list[OptimizationNode]) -> list[str]:
    """Validate acyclicity via Kahn's algorithm and return topological order."""
    node_ids = [n.node_id for n in nodes]
    if len(node_ids) != len(set(node_ids)):
        raise DAGCycleError("Duplicate node_id detected in optimization DAG.")
    id_set = set(node_ids)
    indegree: dict[str, int] = {nid: 0 for nid in node_ids}
    adj: dict[str, list[str]] = {nid: [] for nid in node_ids}

    for node in nodes:
        for dep in node.depends_on:
            if dep not in id_set:
                raise DAGCycleError(
                    f"Node '{node.node_id}' references unknown dependency '{dep}'."
                )
            adj[dep].append(node.node_id)
            indegree[node.node_id] += 1

    queue: deque[str] = deque(sorted(n for n, deg in indegree.items() if deg == 0))
    order: list[str] = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in adj[cur]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(node_ids):
        raise DAGCycleError("Cycle detected in GRPO optimization DAG.")
    return order


class GRPOOptimizeRepository:
    """Thread-safe SQLite WAL repository for R38-F05 GRPO optimization runs."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: GRPOOptimizeCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        order = validate_kahn_dag(payload.nodes)
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            total_w = sum(n.weight for n in payload.nodes)
            reward = min(
                1.0,
                round(
                    payload.baseline_reward
                    + max(0.0, 0.15 - payload.kl_penalty) * min(1.0, total_w / 3.0),
                    4,
                ),
            )
            now = time.time()
            rec_id = f"f05_{uuid.uuid4().hex}"
            dag_doc = json.dumps(
                {
                    "nodes": [n.model_dump(mode="json") for n in payload.nodes],
                    "order": order,
                }
            )
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload.policy_name}:{reward}:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F05}
                    (id, tenant_id, idempotency_key, policy_name,
                     dag_json, reward_score, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'CONVERGED', 1, ?, ?, ?, 0, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.policy_name,
                    dag_doc,
                    reward,
                    payload_json,
                    payload_hash,
                    checksum,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: GRPOOptimizeUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            reward = (
                payload.reward_score
                if payload.reward_score is not None
                else float(existing["reward_score"])
            )
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{reward}:{next_ver}"
            )
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F05}
                SET status = ?, reward_score = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
                    reward,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F05} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F05} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F05} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
