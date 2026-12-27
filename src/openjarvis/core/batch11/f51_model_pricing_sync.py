"""R38-F51: Live Model Pricing & Benchmark Sync."""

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

EVENT_TYPE_F51 = "com.kestrel.r38.live_model_pricing_benchmark_sync.v1"
ALLOWED_STATUSES = frozenset({"active", "stale", "deprecated"})
ALLOWED_FALLBACK_TIERS = frozenset({"economy", "balanced", "frontier"})


def compute_pareto_rank(
    *,
    quality_score: float,
    input_cost_per_1m: float,
    output_cost_per_1m: float,
    latency_p50_ms: float,
) -> float:
    """Compute Pareto efficiency rank (higher is better)."""
    cost_denom = max(0.01, input_cost_per_1m + output_cost_per_1m)
    latency_denom = max(1.0, latency_p50_ms / 100.0)
    return round((quality_score * 100.0) / (cost_denom * latency_denom), 4)


def assign_fallback_tier(
    *,
    input_cost_per_1m: float,
    output_cost_per_1m: float,
) -> str:
    """Assign deterministic fallback cost tier from combined 1M-token cost."""
    total_cost = input_cost_per_1m + output_cost_per_1m
    if total_cost <= 2.0:
        return "economy"
    if total_cost <= 15.0:
        return "balanced"
    return "frontier"


class ModelPricingSyncRequest(BaseModel):
    """Ingest or sync a model pricing and benchmark record."""

    provider: str = Field(..., min_length=1, max_length=64)
    model_id: str = Field(..., min_length=1, max_length=128)
    input_cost_per_1m: float = Field(..., ge=0.0, le=10000.0)
    output_cost_per_1m: float = Field(..., ge=0.0, le=10000.0)
    cached_input_cost_per_1m: float = Field(default=0.0, ge=0.0, le=10000.0)
    latency_p50_ms: float = Field(..., ge=0.0, le=300000.0)
    quality_score: float = Field(..., ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ModelPricingUpdateRequest(BaseModel):
    """Optimistic-lock update for a model pricing record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ModelRankRequest(BaseModel):
    """Request Pareto-ranked models with optional unknown-model fallback."""

    model_id: str | None = Field(default=None, max_length=128)
    preferred_tier: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=200)


class ModelPricingSyncRepository:
    """SQLite WAL repository for R38-F51 live model pricing and benchmarks."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_model_pricing_f51 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    input_cost_per_1m DOUBLE PRECISION NOT NULL,
                    output_cost_per_1m DOUBLE PRECISION NOT NULL,
                    cached_input_cost_per_1m DOUBLE PRECISION NOT NULL,
                    latency_p50_ms DOUBLE PRECISION NOT NULL,
                    quality_score DOUBLE PRECISION NOT NULL,
                    pareto_rank DOUBLE PRECISION NOT NULL,
                    fallback_tier TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f51_tenant_pareto
                    ON jervis_world_model_pricing_f51 (
                        tenant_id, pareto_rank DESC, updated_at DESC
                    )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f51_tenant_model
                    ON jervis_world_model_pricing_f51 (tenant_id, model_id)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "provider": row["provider"],
            "model_id": row["model_id"],
            "input_cost_per_1m": row["input_cost_per_1m"],
            "output_cost_per_1m": row["output_cost_per_1m"],
            "cached_input_cost_per_1m": row["cached_input_cost_per_1m"],
            "latency_p50_ms": row["latency_p50_ms"],
            "quality_score": row["quality_score"],
            "pareto_rank": row["pareto_rank"],
            "fallback_tier": row["fallback_tier"],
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
        payload: ModelPricingSyncRequest,
    ) -> tuple[dict[str, Any], bool]:
        """Idempotently persist a model pricing snapshot with Pareto ranking."""
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.provider.strip():
            raise Batch01ValidationError("provider must not be empty.")
        if not payload.model_id.strip():
            raise Batch01ValidationError("model_id must not be empty.")

        pareto_rank = compute_pareto_rank(
            quality_score=payload.quality_score,
            input_cost_per_1m=payload.input_cost_per_1m,
            output_cost_per_1m=payload.output_cost_per_1m,
            latency_p50_ms=payload.latency_p50_ms,
        )
        fallback_tier = assign_fallback_tier(
            input_cost_per_1m=payload.input_cost_per_1m,
            output_cost_per_1m=payload.output_cost_per_1m,
        )
        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f51_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.model_id}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_model_pricing_f51 (
                    id, tenant_id, idempotency_key, provider, model_id,
                    input_cost_per_1m, output_cost_per_1m,
                    cached_input_cost_per_1m, latency_p50_ms, quality_score,
                    pareto_rank, fallback_tier, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.provider.strip(),
                    payload.model_id.strip(),
                    payload.input_cost_per_1m,
                    payload.output_cost_per_1m,
                    payload.cached_input_cost_per_1m,
                    payload.latency_p50_ms,
                    payload.quality_score,
                    pareto_rank,
                    fallback_tier,
                    "active",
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
                "SELECT * FROM jervis_world_model_pricing_f51 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """Return tenant-scoped model pricing records ordered by recency."""
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def rank_models(
        self,
        *,
        tenant_id: str,
        payload: ModelRankRequest,
    ) -> dict[str, Any]:
        """Return Pareto-sorted tenant models and fallback tier if unknown."""
        if (
            payload.preferred_tier is not None
            and payload.preferred_tier not in ALLOWED_FALLBACK_TIERS
        ):
            raise Batch01ValidationError(
                f"Invalid preferred_tier '{payload.preferred_tier}'. "
                f"Allowed: {sorted(ALLOWED_FALLBACK_TIERS)}."
            )

        safe_limit = max(1, min(payload.limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 "
                "WHERE tenant_id = ? AND status != 'deprecated' "
                "ORDER BY pareto_rank DESC, updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        models = [self._row_to_dict(r) for r in rows]

        requested = payload.model_id.strip() if payload.model_id else None
        matched = (
            next((m for m in models if m["model_id"] == requested), None)
            if requested
            else None
        )

        if matched is not None:
            return {
                "requested_model_id": requested,
                "matched": True,
                "fallback_used": False,
                "fallback_tier": matched["fallback_tier"],
                "recommended_model": matched,
                "models": models,
                "count": len(models),
            }

        fallback_tier = payload.preferred_tier or "economy"
        fallback_used = requested is not None
        if requested is None and models:
            fallback_tier = models[0]["fallback_tier"]
            recommended = models[0]
        else:
            tier_candidates = [m for m in models if m["fallback_tier"] == fallback_tier]
            recommended = (
                tier_candidates[0]
                if tier_candidates
                else (models[0] if models else None)
            )
            if recommended is not None and not payload.preferred_tier:
                fallback_tier = recommended["fallback_tier"]

        return {
            "requested_model_id": requested,
            "matched": False,
            "fallback_used": fallback_used,
            "fallback_tier": fallback_tier,
            "recommended_model": recommended,
            "models": models,
            "count": len(models),
        }

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        """Fetch a single model pricing record by ID."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ModelPricingUpdateRequest,
    ) -> dict[str, Any] | None:
        """Update record status with optimistic version locking."""
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 WHERE id = ?",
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
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_model_pricing_f51 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_model_pricing_f51 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        """Delete a tenant-owned model pricing record."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_model_pricing_f51 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_model_pricing_f51 WHERE id = ?",
                (item_id,),
            )
            return True
