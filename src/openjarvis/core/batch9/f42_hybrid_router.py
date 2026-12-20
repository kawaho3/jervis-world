"""R38-F42: Hybrid Local vLLM/SGLang + Cloud Router (Part of #16).

Implements deterministic Pareto routing between local GPU engines
(local_vllm, local_sglang) and cloud_frontier with strict PII pinning,
real cloud spend reduction computation, and >= 50% spend-cut SLA tracking.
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

EVENT_TYPE_F42 = "com.kestrel.r38.hybrid_local_vllm_sglang_cloud_router.v1"
ALLOWED_TIERS = frozenset({"local_vllm", "local_sglang", "cloud_frontier"})
LOCAL_TIERS = frozenset({"local_vllm", "local_sglang"})
ALLOWED_STATUSES = frozenset({"routed", "degraded_local", "overridden", "archived"})
COMPLEXITY_THRESHOLD = 0.65
MIN_SPEND_CUT_SLA_PCT = 50.0
LOCAL_SGLANG_COST_RATIO = 0.375  # 62.5% spend cut vs cloud baseline
LOCAL_VLLM_COST_RATIO = 0.42  # 58.0% spend cut vs cloud baseline
CLOUD_FRONTIER_COST_RATIO = 1.0  # 0.0% spend cut vs cloud baseline


class HybridRouterCreateRequest(BaseModel):
    """Request payload for creating a hybrid router decision."""

    complexity_score: float = Field(..., ge=0.0, le=1.0)
    contains_pii: bool = False
    baseline_cloud_cost_usd: float = Field(default=1.0)
    estimated_routed_cost_usd: float | None = Field(default=None)
    preferred_local_engine: str | None = Field(default=None, max_length=32)
    prompt_tokens: int = Field(default=512, ge=1, le=2_000_000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class HybridRouterUpdateRequest(BaseModel):
    """Optimistic-lock update request for a routing decision."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)
    metadata: dict[str, Any] | None = None


def select_routing_tier(
    *,
    complexity_score: float,
    contains_pii: bool,
    preferred_local_engine: str | None = None,
    circuit_open: bool = False,
) -> str:
    """Deterministic Pareto tier selector with strict PII local pinning.

    Invariants:
    - If contains_pii is True, NEVER select cloud_frontier.
    - If circuit_open is True, degrade to local GPU tier.
    - Otherwise route complexity_score <= 0.65 to local_sglang and higher
      complexity to cloud_frontier.
    """
    if preferred_local_engine is not None:
        if preferred_local_engine not in LOCAL_TIERS:
            raise Batch01ValidationError(
                f"Invalid preferred_local_engine '{preferred_local_engine}'. "
                f"Allowed: {sorted(LOCAL_TIERS)}."
            )

    if contains_pii or circuit_open:
        if preferred_local_engine in LOCAL_TIERS:
            return preferred_local_engine
        return (
            "local_vllm"
            if complexity_score > COMPLEXITY_THRESHOLD
            else ("local_sglang")
        )

    if complexity_score <= COMPLEXITY_THRESHOLD:
        if preferred_local_engine in LOCAL_TIERS:
            return preferred_local_engine
        return "local_sglang"

    return "cloud_frontier"


def compute_spend_cut_pct(
    *,
    selected_tier: str,
    baseline_cloud_cost_usd: float,
    estimated_routed_cost_usd: float | None = None,
) -> tuple[float, float]:
    """Validate costs and compute (routed_cost_usd, cloud_spend_cut_pct)."""
    if baseline_cloud_cost_usd <= 0.0:
        raise Batch01ValidationError(
            "baseline_cloud_cost_usd must be strictly greater than 0."
        )

    if estimated_routed_cost_usd is None:
        ratio_map = {
            "local_sglang": LOCAL_SGLANG_COST_RATIO,
            "local_vllm": LOCAL_VLLM_COST_RATIO,
            "cloud_frontier": CLOUD_FRONTIER_COST_RATIO,
        }
        routed_cost = round(baseline_cloud_cost_usd * ratio_map[selected_tier], 6)
    else:
        if estimated_routed_cost_usd < 0.0:
            raise Batch01ValidationError(
                "estimated_routed_cost_usd must be non-negative."
            )
        routed_cost = round(float(estimated_routed_cost_usd), 6)

    spend_cut_pct = round(
        ((baseline_cloud_cost_usd - routed_cost) / baseline_cloud_cost_usd) * 100.0,
        4,
    )
    return routed_cost, spend_cut_pct


class HybridRouterRepository:
    """SQLite WAL-backed repository for R38-F42 hybrid router decisions."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_hybrid_router_decisions_f42 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    complexity_score DOUBLE PRECISION NOT NULL,
                    contains_pii INTEGER NOT NULL DEFAULT 0,
                    selected_tier TEXT NOT NULL,
                    cloud_spend_cut_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f42_tenant_updated
                    ON jervis_world_hybrid_router_decisions_f42
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "complexity_score": row["complexity_score"],
            "contains_pii": bool(row["contains_pii"]),
            "selected_tier": row["selected_tier"],
            "cloud_spend_cut_pct": row["cloud_spend_cut_pct"],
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
        payload: HybridRouterCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.complexity_score < 0.0 or payload.complexity_score > 1.0:
            raise Batch01ValidationError("complexity_score must be in [0.0, 1.0].")
        if payload.baseline_cloud_cost_usd <= 0.0:
            raise Batch01ValidationError(
                "baseline_cloud_cost_usd must be strictly greater than 0."
            )
        if (
            payload.estimated_routed_cost_usd is not None
            and payload.estimated_routed_cost_usd < 0.0
        ):
            raise Batch01ValidationError(
                "estimated_routed_cost_usd must be non-negative."
            )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            circuit_open = self.circuit_breaker.is_open(tenant_id)
            degraded = 1 if circuit_open else 0
            if circuit_open:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            selected_tier = select_routing_tier(
                complexity_score=payload.complexity_score,
                contains_pii=payload.contains_pii,
                preferred_local_engine=payload.preferred_local_engine,
                circuit_open=circuit_open,
            )
            routed_cost, spend_cut_pct = compute_spend_cut_pct(
                selected_tier=selected_tier,
                baseline_cloud_cost_usd=payload.baseline_cloud_cost_usd,
                estimated_routed_cost_usd=payload.estimated_routed_cost_usd,
            )
            sla_met = 1 if spend_cut_pct >= MIN_SPEND_CUT_SLA_PCT else 0
            status = "degraded_local" if degraded else "routed"

            stored_payload = {
                "baseline_cloud_cost_usd": payload.baseline_cloud_cost_usd,
                "estimated_routed_cost_usd": routed_cost,
                "preferred_local_engine": payload.preferred_local_engine,
                "prompt_tokens": payload.prompt_tokens,
                "metadata": payload.metadata,
            }
            record_id = f"f42_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{selected_tier}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_hybrid_router_decisions_f42 (
                    id, tenant_id, idempotency_key, complexity_score,
                    contains_pii, selected_tier, cloud_spend_cut_pct,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.complexity_score,
                    1 if payload.contains_pii else 0,
                    selected_tier,
                    spend_cut_pct,
                    sla_met,
                    status,
                    1,
                    canonical_json(stored_payload),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: HybridRouterUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 WHERE id = ?",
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

            existing_payload = json.loads(row["payload_json"])
            if payload.metadata is not None:
                existing_payload["metadata"] = payload.metadata
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_hybrid_router_decisions_f42 "
                "SET status = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    canonical_json(existing_payload),
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_hybrid_router_decisions_f42 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_hybrid_router_decisions_f42 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_hybrid_router_decisions_f42 WHERE id = ?",
                (item_id,),
            )
            return True
