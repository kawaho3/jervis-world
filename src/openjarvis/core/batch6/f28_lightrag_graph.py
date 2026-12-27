"""R38-F28: R42 LightRAG Multi-Hop Context Enrichment.

Implements incremental entity/edge graph ingestion, deterministic 2-hop BFS
context neighborhood enrichment with edge weights, optional DAG cycle checking
via Kahn's algorithm, and < 200ms P95 2-hop hybrid graph query SLA tracking.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from collections import deque
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F28 = "com.kestrel.r38.r42_lightrag_multi_hop_context_enrichment.v1"
MAX_QUERY_P95_MS = 200.0


class GraphEdge(BaseModel):
    """Directed semantic relationship edge between two knowledge entities."""

    source: str = Field(..., min_length=1, max_length=120)
    target: str = Field(..., min_length=1, max_length=120)
    relation: str = Field(..., min_length=1, max_length=64)
    weight: float = Field(default=1.0, gt=0.0, le=10.0)


class LightRAGCreateRequest(BaseModel):
    """Create request ingesting entities/edges and running 2-hop enrichment."""

    graph_namespace: str = Field(..., min_length=2, max_length=100)
    seed_entity: str = Field(..., min_length=1, max_length=120)
    entities: list[str] = Field(..., min_length=1, max_length=200)
    edges: list[GraphEdge] = Field(..., min_length=1, max_length=400)
    enforce_acyclic: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class LightRAGUpdateRequest(BaseModel):
    """Optimistic-lock update adding edges or changing status."""

    expected_version: int = Field(..., ge=1)
    additional_edges: list[GraphEdge] | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def _check_acyclic_kahn(entities: list[str], edges: list[GraphEdge]) -> None:
    nodes = set(entities)
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    indeg: dict[str, int] = {n: 0 for n in nodes}
    for e in edges:
        nodes.add(e.source)
        nodes.add(e.target)
        adj.setdefault(e.source, []).append(e.target)
        adj.setdefault(e.target, [])
        indeg.setdefault(e.source, 0)
        indeg[e.target] = indeg.get(e.target, 0) + 1
    q = deque(sorted(n for n, d in indeg.items() if d == 0))
    visited = 0
    while q:
        cur = q.popleft()
        visited += 1
        for nxt in adj.get(cur, []):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    if visited != len(nodes):
        raise Batch01ValidationError("Knowledge graph contains a directed cycle.")


def compute_two_hop_context(
    *,
    seed_entity: str,
    entities: list[str],
    edges: list[GraphEdge],
    enforce_acyclic: bool = False,
) -> tuple[dict[str, Any], float]:
    """Run deterministic 2-hop BFS from seed_entity and rank reachable paths."""
    node_set = set(entities)
    if seed_entity not in node_set:
        raise Batch01ValidationError(
            f"seed_entity '{seed_entity}' is not present in entities."
        )
    if enforce_acyclic:
        _check_acyclic_kahn(entities, edges)

    t0 = time.perf_counter()
    adj: dict[str, list[GraphEdge]] = {}
    for edge in edges:
        adj.setdefault(edge.source, []).append(edge)

    hop1: list[dict[str, Any]] = []
    hop2: list[dict[str, Any]] = []
    seen_hop1: set[str] = set()

    for e1 in sorted(adj.get(seed_entity, []), key=lambda x: (-x.weight, x.target)):
        hop1.append(
            {
                "entity": e1.target,
                "relation": e1.relation,
                "weight": e1.weight,
            }
        )
        seen_hop1.add(e1.target)
        for e2 in sorted(adj.get(e1.target, []), key=lambda x: (-x.weight, x.target)):
            if e2.target == seed_entity:
                continue
            hop2.append(
                {
                    "via": e1.target,
                    "entity": e2.target,
                    "path": f"{e1.relation} -> {e2.relation}",
                    "score": round(e1.weight * e2.weight, 4),
                }
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    context = {
        "seed": seed_entity,
        "hop1_count": len(hop1),
        "hop2_count": len(hop2),
        "hop1": hop1,
        "hop2": hop2,
        "reachable_entities": sorted(seen_hop1 | {h["entity"] for h in hop2}),
    }
    return context, elapsed_ms


class LightRAGGraphRepository:
    """SQLite WAL-backed repository for R38-F28 LightRAG graph enrichment."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_graph_sync_entities_f28 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    graph_namespace TEXT NOT NULL,
                    entities_json TEXT NOT NULL,
                    edges_json TEXT NOT NULL,
                    two_hop_context_json TEXT NOT NULL,
                    query_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f28_tenant_updated
                    ON jervis_world_graph_sync_entities_f28 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "graph_namespace": row["graph_namespace"],
            "entities": json.loads(row["entities_json"]),
            "edges": json.loads(row["edges_json"]),
            "two_hop_context": json.loads(row["two_hop_context_json"]),
            "query_p95_ms": row["query_p95_ms"],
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
        payload: LightRAGCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_graph_sync_entities_f28 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            context, elapsed_ms = compute_two_hop_context(
                seed_entity=payload.seed_entity,
                entities=payload.entities,
                edges=payload.edges,
                enforce_acyclic=payload.enforce_acyclic,
            )
            sla_met = 1 if elapsed_ms < MAX_QUERY_P95_MS else 0
            record_id = f"f28_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_graph_sync_entities_f28 (
                    id, tenant_id, idempotency_key, graph_namespace,
                    entities_json, edges_json, two_hop_context_json,
                    query_p95_ms, sla_met, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.graph_namespace,
                    canonical_json(sorted(set(payload.entities))),
                    canonical_json([e.model_dump() for e in payload.edges]),
                    canonical_json(context),
                    elapsed_ms,
                    sla_met,
                    "enriched",
                    1,
                    canonical_json(
                        {
                            "seed_entity": payload.seed_entity,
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
                "SELECT * FROM jervis_world_graph_sync_entities_f28 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_graph_sync_entities_f28 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_graph_sync_entities_f28 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: LightRAGUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"enriched", "reindexing", "stale", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_graph_sync_entities_f28 WHERE id = ?",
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

            entities = list(json.loads(row["entities_json"]))
            edges = [GraphEdge(**e) for e in json.loads(row["edges_json"])]
            stored = json.loads(row["payload_json"])
            if payload.additional_edges:
                edges.extend(payload.additional_edges)
                for e in payload.additional_edges:
                    if e.source not in entities:
                        entities.append(e.source)
                    if e.target not in entities:
                        entities.append(e.target)
                context, elapsed_ms = compute_two_hop_context(
                    seed_entity=stored["seed_entity"],
                    entities=entities,
                    edges=edges,
                )
            else:
                context = json.loads(row["two_hop_context_json"])
                elapsed_ms = float(row["query_p95_ms"])

            new_status = payload.status or row["status"]
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_graph_sync_entities_f28 "
                "SET entities_json = ?, edges_json = ?, two_hop_context_json = ?, "
                "query_p95_ms = ?, status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    canonical_json(sorted(set(entities))),
                    canonical_json([e.model_dump() for e in edges]),
                    canonical_json(context),
                    elapsed_ms,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_graph_sync_entities_f28 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_graph_sync_entities_f28 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_graph_sync_entities_f28 WHERE id = ?",
                (item_id,),
            )
            return True
