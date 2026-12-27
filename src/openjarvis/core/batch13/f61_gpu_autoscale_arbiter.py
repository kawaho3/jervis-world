"""R38-F61: GPU Autoscale & Spot-Instance Arbiter."""

from __future__ import annotations

import hashlib
import json
import math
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

EVENT_TYPE_F61 = "com.kestrel.r38.gpu_autoscale_spot_instance_arbiter.v1"
COLD_START_SLA_SECONDS = 45.0

ALLOWED_RUNTIMES = frozenset({"sglang", "vllm"})
ALLOWED_STATUSES = frozenset({"scaled_spot", "cloud_overflow", "archived"})


class GpuAutoscaleRequest(BaseModel):
    gpu_sku: str = Field(..., min_length=2, max_length=64)
    runtime_engine: str = Field(default="sglang", min_length=2, max_length=32)
    queue_depth: int = Field(..., ge=0)
    spot_price_usd_hr: float = Field(..., gt=0.0)
    on_demand_price_usd_hr: float = Field(..., gt=0.0)
    cold_start_seconds: float = Field(default=28.0, ge=0.0)
    weights_encrypted: bool = Field(default=True)
    spot_preempted: bool = Field(default=False)


class GpuAutoscaleUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class GpuAutoscaleArbiterRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_gpu_autoscale_f61 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    gpu_sku TEXT NOT NULL,
                    runtime_engine TEXT NOT NULL,
                    queue_depth INTEGER NOT NULL,
                    target_replicas INTEGER NOT NULL,
                    spot_price_usd_hr DOUBLE PRECISION NOT NULL,
                    on_demand_price_usd_hr DOUBLE PRECISION NOT NULL,
                    savings_pct DOUBLE PRECISION NOT NULL,
                    cold_start_seconds DOUBLE PRECISION NOT NULL,
                    cold_start_sla_met INTEGER NOT NULL DEFAULT 1,
                    weights_encrypted INTEGER NOT NULL DEFAULT 1,
                    spot_preempted INTEGER NOT NULL DEFAULT 0,
                    overflow_target TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f61_tenant_sku
                    ON jervis_world_gpu_autoscale_f61
                    (tenant_id, gpu_sku, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "gpu_sku": row["gpu_sku"],
            "runtime_engine": row["runtime_engine"],
            "queue_depth": int(row["queue_depth"]),
            "target_replicas": int(row["target_replicas"]),
            "spot_price_usd_hr": float(row["spot_price_usd_hr"]),
            "on_demand_price_usd_hr": float(row["on_demand_price_usd_hr"]),
            "savings_pct": float(row["savings_pct"]),
            "cold_start_seconds": float(row["cold_start_seconds"]),
            "cold_start_sla_met": bool(row["cold_start_sla_met"]),
            "weights_encrypted": bool(row["weights_encrypted"]),
            "spot_preempted": bool(row["spot_preempted"]),
            "overflow_target": row["overflow_target"],
            "status": row["status"],
            "version": int(row["version"]),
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
        payload: GpuAutoscaleRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        gpu_sku = payload.gpu_sku.strip()
        if not gpu_sku:
            raise Batch01ValidationError("gpu_sku must not be empty.")

        if not payload.weights_encrypted:
            raise Batch01ValidationError("Encrypted model weights required")

        runtime_engine = payload.runtime_engine.strip().lower()
        if runtime_engine not in ALLOWED_RUNTIMES:
            raise Batch01ValidationError(
                f"Unsupported runtime_engine '{payload.runtime_engine}'. "
                f"Allowed: {sorted(ALLOWED_RUNTIMES)}."
            )

        queue_depth = int(payload.queue_depth)
        spot_price = float(payload.spot_price_usd_hr)
        on_demand_price = float(payload.on_demand_price_usd_hr)
        cold_start = float(payload.cold_start_seconds)
        spot_preempted = bool(payload.spot_preempted)

        target_replicas = max(1, min(64, math.ceil(queue_depth / 8)))
        savings_pct = round(max(0.0, (1.0 - spot_price / on_demand_price) * 100.0), 2)
        cold_start_sla_met = cold_start < COLD_START_SLA_SECONDS

        if spot_preempted:
            overflow_target = "cloud-on-demand"
            status = "cloud_overflow"
        else:
            overflow_target = "spot-pool"
            status = "scaled_spot"

        safe_payload = {
            "gpu_sku": gpu_sku,
            "runtime_engine": runtime_engine,
            "queue_depth": queue_depth,
            "target_replicas": target_replicas,
            "spot_price_usd_hr": spot_price,
            "on_demand_price_usd_hr": on_demand_price,
            "savings_pct": savings_pct,
            "cold_start_seconds": cold_start,
            "cold_start_sla_met": cold_start_sla_met,
            "weights_encrypted": True,
            "spot_preempted": spot_preempted,
            "overflow_target": overflow_target,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_gpu_autoscale_f61 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f61_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{gpu_sku}:{runtime_engine}:"
                f"{target_replicas}:{overflow_target}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_gpu_autoscale_f61 (
                    id, tenant_id, idempotency_key, gpu_sku, runtime_engine,
                    queue_depth, target_replicas, spot_price_usd_hr,
                    on_demand_price_usd_hr, savings_pct, cold_start_seconds,
                    cold_start_sla_met, weights_encrypted, spot_preempted,
                    overflow_target, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    gpu_sku,
                    runtime_engine,
                    queue_depth,
                    target_replicas,
                    spot_price,
                    on_demand_price,
                    savings_pct,
                    cold_start,
                    1 if cold_start_sla_met else 0,
                    1,
                    1 if spot_preempted else 0,
                    overflow_target,
                    status,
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
                "SELECT * FROM jervis_world_gpu_autoscale_f61 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_gpu_autoscale_f61 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_gpu_autoscale_f61 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: GpuAutoscaleUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_gpu_autoscale_f61 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{new_version}:{payload.status}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_gpu_autoscale_f61 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    record_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_gpu_autoscale_f61 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_gpu_autoscale_f61 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
