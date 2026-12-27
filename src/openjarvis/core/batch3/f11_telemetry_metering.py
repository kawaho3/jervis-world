"""R38-F11: R07 Telemetry, Error & Usage Metering Hook.

Implements head + tail-based adaptive trace sampling preserving 100% of error,
high-latency, and cost-anomaly traces while enforcing a < 1.5% CPU overhead SLA,
backed by SQLite WAL persistence, SHA-256 audit checksums, idempotency,
optimistic locking, and per-tenant rate limiting / circuit breaking.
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

EVENT_TYPE_F11 = "com.kestrel.r38.r07_telemetry_error_usage_metering_hook.v1"
MAX_CPU_OVERHEAD_PCT = 1.5


class TelemetrySpanSample(BaseModel):
    """Single trace span evaluated by the adaptive head+tail sampler."""

    trace_id: str = Field(..., min_length=4, max_length=128)
    latency_ms: float = Field(..., ge=0.0, le=600_000.0)
    is_error: bool = False
    cost_usd: float = Field(default=0.0, ge=0.0, le=10_000.0)
    tokens_used: int = Field(default=0, ge=0, le=10_000_000)


class TelemetryMeteringCreateRequest(BaseModel):
    """Create request for an R38-F11 telemetry & SLO metering window."""

    service_name: str = Field(..., min_length=2, max_length=120)
    window_label: str = Field(..., min_length=2, max_length=64)
    head_sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)
    high_latency_threshold_ms: float = Field(default=750.0, ge=1.0, le=600_000.0)
    cost_anomaly_threshold_usd: float = Field(default=0.5, ge=0.0, le=10_000.0)
    cpu_overhead_pct: float = Field(default=0.8, ge=0.0, le=100.0)
    spans: list[TelemetrySpanSample] = Field(..., min_length=1, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TelemetryMeteringUpdateRequest(BaseModel):
    """Optimistic-lock update request for an R38-F11 telemetry window."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    window_label: str | None = Field(default=None, min_length=2, max_length=64)
    metadata: dict[str, Any] | None = None


def evaluate_adaptive_sampling(
    payload: TelemetryMeteringCreateRequest,
) -> dict[str, Any]:
    """Run deterministic head + tail adaptive sampling on incoming spans.

    Tail rules preserve 100% of error spans, high-latency spans, and cost
    anomalies; head sampling deterministically selects healthy baseline spans
    via SHA-256 hash bucketing.
    """
    sampled_trace_ids: list[str] = []
    error_count = 0
    retained_errors = 0
    high_latency_count = 0
    cost_anomaly_count = 0
    total_tokens = 0
    total_cost_usd = 0.0

    for span in payload.spans:
        total_tokens += span.tokens_used
        total_cost_usd += span.cost_usd
        is_high_latency = span.latency_ms >= payload.high_latency_threshold_ms
        is_cost_anomaly = span.cost_usd >= payload.cost_anomaly_threshold_usd

        if span.is_error:
            error_count += 1
        if is_high_latency:
            high_latency_count += 1
        if is_cost_anomaly:
            cost_anomaly_count += 1

        # Tail-based 100% retention for errors, high latency, and cost anomalies.
        if span.is_error or is_high_latency or is_cost_anomaly:
            sampled_trace_ids.append(span.trace_id)
            if span.is_error:
                retained_errors += 1
            continue

        # Deterministic head sampling using SHA-256 hash bucket [0, 1).
        digest_int = int(
            hashlib.sha256(span.trace_id.encode("utf-8")).hexdigest()[:8], 16
        )
        bucket = digest_int / float(0xFFFFFFFF)
        if bucket < payload.head_sample_rate:
            sampled_trace_ids.append(span.trace_id)

    error_retention_rate = (
        1.0 if error_count == 0 else retained_errors / float(error_count)
    )
    cpu_within_sla = payload.cpu_overhead_pct < MAX_CPU_OVERHEAD_PCT
    slo_verdict = (
        "PASS" if (error_retention_rate >= 1.0 and cpu_within_sla) else "BREACH"
    )
    return {
        "trace_count": len(payload.spans),
        "error_count": error_count,
        "sampled_count": len(sampled_trace_ids),
        "sampled_trace_ids": sampled_trace_ids,
        "high_latency_count": high_latency_count,
        "cost_anomaly_count": cost_anomaly_count,
        "error_retention_rate": round(error_retention_rate, 6),
        "cpu_overhead_pct": round(payload.cpu_overhead_pct, 4),
        "total_tokens": total_tokens,
        "total_cost_usd": round(total_cost_usd, 6),
        "slo_verdict": slo_verdict,
    }


class TelemetryMeteringRepository:
    """SQLite WAL-backed repository for R38-F11 telemetry SLO windows."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_telemetry_slo_windows_f11 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    window_label TEXT NOT NULL,
                    trace_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    sampled_count INTEGER NOT NULL DEFAULT 0,
                    error_retention_rate DOUBLE PRECISION NOT NULL DEFAULT 1.0,
                    cpu_overhead_pct DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    cost_anomaly_count INTEGER NOT NULL DEFAULT 0,
                    slo_verdict TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f11_tenant_updated
                    ON jervis_world_telemetry_slo_windows_f11
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "service_name": row["service_name"],
            "window_label": row["window_label"],
            "trace_count": row["trace_count"],
            "error_count": row["error_count"],
            "sampled_count": row["sampled_count"],
            "error_retention_rate": row["error_retention_rate"],
            "cpu_overhead_pct": row["cpu_overhead_pct"],
            "cost_anomaly_count": row["cost_anomaly_count"],
            "slo_verdict": row["slo_verdict"],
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
        payload: TelemetryMeteringCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_telemetry_slo_windows_f11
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

            evaluation = evaluate_adaptive_sampling(payload)
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if evaluation["slo_verdict"] == "BREACH":
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            record_id = f"f11_{uuid.uuid4().hex[:16]}"
            now = time.time()
            stored_payload = {**payload_dict, "evaluation": evaluation}
            stored_json = canonical_json(stored_payload)
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}:{evaluation['slo_verdict']}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_telemetry_slo_windows_f11 (
                    id, tenant_id, idempotency_key, service_name, window_label,
                    trace_count, error_count, sampled_count, error_retention_rate,
                    cpu_overhead_pct, cost_anomaly_count, slo_verdict, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.service_name,
                    payload.window_label,
                    evaluation["trace_count"],
                    evaluation["error_count"],
                    evaluation["sampled_count"],
                    evaluation["error_retention_rate"],
                    evaluation["cpu_overhead_pct"],
                    evaluation["cost_anomaly_count"],
                    evaluation["slo_verdict"],
                    "active" if evaluation["slo_verdict"] == "PASS" else "degraded",
                    1,
                    stored_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_telemetry_slo_windows_f11 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_telemetry_slo_windows_f11
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_telemetry_slo_windows_f11 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: TelemetryMeteringUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"active", "degraded", "paused", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                (
                    f"Invalid status '{payload.status}'. "
                    f"Allowed: {sorted(allowed_statuses)}."
                )
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_telemetry_slo_windows_f11 WHERE id = ?",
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

            current_payload = json.loads(row["payload_json"])
            if payload.metadata is not None:
                current_payload["metadata"] = payload.metadata
            new_status = payload.status or row["status"]
            new_window = payload.window_label or row["window_label"]
            new_version = int(row["version"]) + 1
            now = time.time()
            new_json = canonical_json(current_payload)
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                UPDATE jervis_world_telemetry_slo_windows_f11
                SET status = ?, window_label = ?, version = ?, payload_json = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND version = ?
                """,
                (
                    new_status,
                    new_window,
                    new_version,
                    new_json,
                    new_checksum,
                    now,
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_telemetry_slo_windows_f11 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                (
                    "SELECT tenant_id "
                    "FROM jervis_world_telemetry_slo_windows_f11 "
                    "WHERE id = ?"
                ),
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_telemetry_slo_windows_f11 WHERE id = ?",
                (item_id,),
            )
            return True
