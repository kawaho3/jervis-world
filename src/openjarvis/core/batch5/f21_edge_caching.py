"""R38-F21: Edge Caching, Streaming & Latency Optimization.

Implements singleflight request coalescing, SHA-256 edge cache key hashing,
P95 latency reduction analysis against the 40% SLA target, and SQLite WAL
persistence for benchmark runs.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F21 = "com.kestrel.r38.edge_caching_streaming_latency_optimization.v1"
SLA_REDUCTION_THRESHOLD_PCT = 40.0
ALLOWED_STATUSES = frozenset({"sla_met", "sla_unmet", "active", "degraded", "archived"})


class EdgeCacheBenchmarkCreateRequest(BaseModel):
    """Create request for an edge caching & latency benchmark run."""

    cache_namespace: str = Field(..., min_length=1, max_length=120)
    cache_key: str = Field(..., min_length=1, max_length=512)
    baseline_p95_ms: float = Field(..., gt=0.0)
    optimized_p95_ms: float = Field(..., gt=0.0)
    coalesced_requests: int = Field(default=1, ge=1)
    ttl_seconds: int = Field(default=60, ge=1, le=86_400)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EdgeCacheBenchmarkUpdateRequest(BaseModel):
    """Optimistic-lock update request for a benchmark run."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    optimized_p95_ms: float | None = Field(default=None, gt=0.0)
    coalesced_requests: int | None = Field(default=None, ge=1)
    ttl_seconds: int | None = Field(default=None, ge=1, le=86_400)
    metadata: dict[str, Any] | None = None


def compute_cache_key_hash(cache_namespace: str, cache_key: str) -> str:
    """Compute a deterministic SHA-256 hash for a namespaced edge cache key."""
    # Keep existing simple namespaces stable. Reserve the version prefix so
    # no legacy namespace can be mistaken for a structured key.
    if ":" in cache_namespace or cache_namespace.startswith("v2@"):
        pair = json.dumps([cache_namespace, cache_key], separators=(",", ":"))
        material = ("v2@" + pair).encode("utf-8")
    else:
        material = f"{cache_namespace}:{cache_key}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def analyze_edge_latency(
    *,
    cache_namespace: str,
    cache_key: str,
    baseline_p95_ms: float,
    optimized_p95_ms: float,
    coalesced_requests: int,
    ttl_seconds: int,
) -> dict[str, Any]:
    """Compute SHA-256 cache key hash, P95 reduction %, and SLA compliance."""
    ns = cache_namespace.strip()
    key = cache_key.strip()
    if not ns:
        raise Batch01ValidationError("cache_namespace must not be blank.")
    if not key:
        raise Batch01ValidationError("cache_key must not be blank.")
    if not math.isfinite(baseline_p95_ms) or baseline_p95_ms <= 0.0:
        raise Batch01ValidationError("baseline_p95_ms must be finite and > 0.")
    if not math.isfinite(optimized_p95_ms) or optimized_p95_ms <= 0.0:
        raise Batch01ValidationError("optimized_p95_ms must be finite and > 0.")
    if coalesced_requests < 1:
        raise Batch01ValidationError("coalesced_requests must be >= 1.")
    if ttl_seconds < 1 or ttl_seconds > 86_400:
        raise Batch01ValidationError("ttl_seconds must be between 1 and 86400.")

    cache_key_hash = compute_cache_key_hash(ns, key)
    raw_pct = ((baseline_p95_ms - optimized_p95_ms) / baseline_p95_ms) * 100.0
    latency_reduction_pct = round(raw_pct, 2)
    sla_met = latency_reduction_pct >= SLA_REDUCTION_THRESHOLD_PCT
    return {
        "cache_namespace": ns,
        "cache_key_hash": cache_key_hash,
        "baseline_p95_ms": float(baseline_p95_ms),
        "optimized_p95_ms": float(optimized_p95_ms),
        "latency_reduction_pct": latency_reduction_pct,
        "coalesced_requests": int(coalesced_requests),
        "ttl_seconds": int(ttl_seconds),
        "sla_met": sla_met,
        "status": "sla_met" if sla_met else "sla_unmet",
    }


class _InflightFlight:
    """Internal synchronization slot for an active singleflight call."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None
        self.waiters = 1


class SingleflightCoalescer:
    """Thread-safe singleflight coalescer with TTL-bounded edge cache entries."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[str, _InflightFlight] = {}
        self._cache: dict[str, tuple[float, Any]] = {}

    def do(
        self,
        key: str,
        ttl_seconds: int,
        fn: Callable[[], Any],
    ) -> tuple[Any, bool, int]:
        """Execute ``fn`` once per concurrent/cached key.

        Returns ``(value, shared_or_cached, coalesced_count)``.
        """
        with self._lock:
            now = time.monotonic()
            cached = self._cache.get(key)
            if cached is not None:
                expires_at, value = cached
                if now < expires_at:
                    return value, True, 1
                self._cache.pop(key, None)

            flight = self._inflight.get(key)
            if flight is not None:
                flight.waiters += 1
                is_leader = False
            else:
                flight = _InflightFlight()
                self._inflight[key] = flight
                is_leader = True

        if not is_leader:
            flight.event.wait()
            if flight.error is not None:
                raise flight.error
            return flight.result, True, flight.waiters

        try:
            value = fn()
            flight.result = value
            with self._lock:
                if self._inflight.get(key) is flight:
                    if ttl_seconds > 0:
                        self._cache[key] = (time.monotonic() + ttl_seconds, value)
                    del self._inflight[key]
                total = flight.waiters
            return value, False, total
        except BaseException as exc:
            flight.error = exc
            with self._lock:
                if self._inflight.get(key) is flight:
                    del self._inflight[key]
            raise
        finally:
            flight.event.set()

    def invalidate(self, key: str) -> None:
        """Detach the old flight without stranding its existing waiters."""
        with self._lock:
            self._cache.pop(key, None)
            self._inflight.pop(key, None)


class EdgeCachingRepository:
    """SQLite WAL-backed repository for R38-F21 benchmark runs."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._degraded_tenants: set[str] = set()
        self.circuit_breaker = SlidingWindowCircuitBreaker()
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self.coalescer = SingleflightCoalescer()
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
                CREATE TABLE IF NOT EXISTS jervis_world_perf_benchmark_runs_f21 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    cache_namespace TEXT NOT NULL,
                    cache_key_hash TEXT NOT NULL,
                    baseline_p95_ms DOUBLE PRECISION NOT NULL,
                    optimized_p95_ms DOUBLE PRECISION NOT NULL,
                    latency_reduction_pct DOUBLE PRECISION NOT NULL,
                    coalesced_requests INTEGER NOT NULL DEFAULT 1,
                    ttl_seconds INTEGER NOT NULL DEFAULT 60,
                    sla_met INTEGER NOT NULL DEFAULT 0,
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
                CREATE INDEX IF NOT EXISTS idx_f21_tenant_updated
                    ON jervis_world_perf_benchmark_runs_f21 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "cache_namespace": row["cache_namespace"],
            "cache_key_hash": row["cache_key_hash"],
            "baseline_p95_ms": float(row["baseline_p95_ms"]),
            "optimized_p95_ms": float(row["optimized_p95_ms"]),
            "latency_reduction_pct": float(row["latency_reduction_pct"]),
            "coalesced_requests": int(row["coalesced_requests"]),
            "ttl_seconds": int(row["ttl_seconds"]),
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
        payload: EdgeCacheBenchmarkCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        metrics = analyze_edge_latency(
            cache_namespace=payload.cache_namespace,
            cache_key=payload.cache_key,
            baseline_p95_ms=payload.baseline_p95_ms,
            optimized_p95_ms=payload.optimized_p95_ms,
            coalesced_requests=payload.coalesced_requests,
            ttl_seconds=payload.ttl_seconds,
        )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f21_{uuid.uuid4().hex[:16]}"
            now = time.time()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if not metrics["sla_met"]:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            checksum_src = (
                f"{record_id}:{tenant_id}:{payload_hash}:"
                f"{metrics['cache_key_hash']}:{metrics['latency_reduction_pct']}"
            )
            audit_checksum = hashlib.sha256(checksum_src.encode("utf-8")).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_perf_benchmark_runs_f21 (
                    id, tenant_id, idempotency_key, cache_namespace,
                    cache_key_hash, baseline_p95_ms, optimized_p95_ms,
                    latency_reduction_pct, coalesced_requests, ttl_seconds,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    metrics["cache_namespace"],
                    metrics["cache_key_hash"],
                    metrics["baseline_p95_ms"],
                    metrics["optimized_p95_ms"],
                    metrics["latency_reduction_pct"],
                    metrics["coalesced_requests"],
                    metrics["ttl_seconds"],
                    1 if metrics["sla_met"] else 0,
                    metrics["status"],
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
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: EdgeCacheBenchmarkUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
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

            baseline = float(row["baseline_p95_ms"])
            optimized = (
                float(payload.optimized_p95_ms)
                if payload.optimized_p95_ms is not None
                else float(row["optimized_p95_ms"])
            )
            if not math.isfinite(optimized) or optimized <= 0.0:
                raise Batch01ValidationError("optimized_p95_ms must be finite and > 0.")

            raw_pct = ((baseline - optimized) / baseline) * 100.0
            reduction_pct = round(raw_pct, 2)
            sla_met = reduction_pct >= SLA_REDUCTION_THRESHOLD_PCT
            new_coalesced = (
                int(payload.coalesced_requests)
                if payload.coalesced_requests is not None
                else int(row["coalesced_requests"])
            )
            new_ttl = (
                int(payload.ttl_seconds)
                if payload.ttl_seconds is not None
                else int(row["ttl_seconds"])
            )
            new_status = (
                payload.status
                if payload.status is not None
                else ("sla_met" if sla_met else "sla_unmet")
            )
            new_meta = (
                canonical_json(payload.metadata)
                if payload.metadata is not None
                else row["payload_json"]
            )
            new_version = int(row["version"]) + 1
            checksum_src = (
                f"{item_id}:{tenant_id}:{new_version}:{reduction_pct}:{new_status}"
            )
            new_checksum = hashlib.sha256(checksum_src.encode("utf-8")).hexdigest()

            conn.execute(
                "UPDATE jervis_world_perf_benchmark_runs_f21 "
                "SET optimized_p95_ms = ?, latency_reduction_pct = ?, "
                "coalesced_requests = ?, ttl_seconds = ?, sla_met = ?, "
                "status = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    optimized,
                    reduction_pct,
                    new_coalesced,
                    new_ttl,
                    1 if sla_met else 0,
                    new_status,
                    new_version,
                    new_meta,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, cache_key_hash "
                "FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            self.coalescer.invalidate(f"{tenant_id}:{row['cache_key_hash']}")
            conn.execute(
                "DELETE FROM jervis_world_perf_benchmark_runs_f21 WHERE id = ?",
                (item_id,),
            )
            return True
