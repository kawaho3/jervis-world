"""R38-F64: Cross-Repo Chargeback & Stripe Metering."""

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

EVENT_TYPE_F64 = "com.kestrel.r38.cross_repo_chargeback_stripe_metering.v1"
_ALLOWED_STATUSES = frozenset({"metered", "anomaly_flagged", "invoiced", "archived"})


class ChargebackMeterRequest(BaseModel):
    repo_slug: str = Field(..., min_length=2, max_length=128)
    stripe_customer_id: str = Field(..., min_length=4, max_length=128)
    input_tokens: int = Field(..., ge=0, le=500_000_000)
    output_tokens: int = Field(..., ge=0, le=500_000_000)
    unit_cost_per_1k_usd: float = Field(default=0.002, gt=0.0, le=100.0)
    baseline_hourly_usd: float = Field(default=50.0, gt=0.0, le=1_000_000.0)
    late_stream_flush: bool = False


class ChargebackMeterUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ChargebackStripeRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_chargeback_meter_f64 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    repo_slug TEXT NOT NULL,
                    stripe_customer_id TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL,
                    output_tokens INTEGER NOT NULL,
                    total_tokens INTEGER NOT NULL,
                    unit_cost_per_1k_usd DOUBLE PRECISION NOT NULL,
                    total_cost_usd DOUBLE PRECISION NOT NULL,
                    baseline_hourly_usd DOUBLE PRECISION NOT NULL,
                    anomaly_alert INTEGER NOT NULL DEFAULT 0,
                    late_stream_flush INTEGER NOT NULL DEFAULT 0,
                    stripe_event_id TEXT NOT NULL,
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
                CREATE TABLE IF NOT EXISTS jervis_world_chargeback_ledger_f64 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    meter_id TEXT NOT NULL,
                    repo_slug TEXT NOT NULL,
                    total_tokens INTEGER NOT NULL,
                    total_cost_usd DOUBLE PRECISION NOT NULL,
                    created_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f64_tenant_repo
                    ON jervis_world_chargeback_meter_f64
                    (tenant_id, repo_slug, updated_at)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f64_ledger_tenant
                    ON jervis_world_chargeback_ledger_f64
                    (tenant_id, created_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "repo_slug": row["repo_slug"],
            "stripe_customer_id": row["stripe_customer_id"],
            "input_tokens": row["input_tokens"],
            "output_tokens": row["output_tokens"],
            "total_tokens": row["total_tokens"],
            "unit_cost_per_1k_usd": row["unit_cost_per_1k_usd"],
            "total_cost_usd": row["total_cost_usd"],
            "baseline_hourly_usd": row["baseline_hourly_usd"],
            "anomaly_alert": bool(row["anomaly_alert"]),
            "late_stream_flush": bool(row["late_stream_flush"]),
            "stripe_event_id": row["stripe_event_id"],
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
        payload: ChargebackMeterRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.stripe_customer_id.startswith("cus_"):
            raise Batch01ValidationError("stripe_customer_id must start with 'cus_'.")
        total_tokens = payload.input_tokens + payload.output_tokens
        if total_tokens <= 0:
            raise Batch01ValidationError("Total tokens must be greater than zero.")

        total_cost_usd = round(
            (total_tokens / 1000.0) * payload.unit_cost_per_1k_usd, 6
        )
        anomaly_alert = total_cost_usd > (payload.baseline_hourly_usd * 2.5)
        status = "anomaly_flagged" if anomaly_alert else "metered"
        stripe_event_id = (
            "mtr_evt_"
            + hashlib.sha256(
                f"{tenant_id}:{idempotency_key}:{payload.repo_slug}".encode("utf-8")
            ).hexdigest()[:16]
        )

        safe_payload = {
            "repo_slug": payload.repo_slug.strip(),
            "stripe_customer_id": payload.stripe_customer_id.strip(),
            "input_tokens": payload.input_tokens,
            "output_tokens": payload.output_tokens,
            "total_tokens": total_tokens,
            "unit_cost_per_1k_usd": payload.unit_cost_per_1k_usd,
            "total_cost_usd": total_cost_usd,
            "baseline_hourly_usd": payload.baseline_hourly_usd,
            "anomaly_alert": anomaly_alert,
            "late_stream_flush": payload.late_stream_flush,
            "stripe_event_id": stripe_event_id,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_chargeback_meter_f64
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
            rec_id = f"f64_{uuid.uuid4().hex[:16]}"
            ledger_id = f"f64l_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_chargeback_meter_f64 (
                    id, tenant_id, idempotency_key, repo_slug,
                    stripe_customer_id, input_tokens, output_tokens,
                    total_tokens, unit_cost_per_1k_usd, total_cost_usd,
                    baseline_hourly_usd, anomaly_alert, late_stream_flush,
                    stripe_event_id, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.repo_slug.strip(),
                    payload.stripe_customer_id.strip(),
                    payload.input_tokens,
                    payload.output_tokens,
                    total_tokens,
                    payload.unit_cost_per_1k_usd,
                    total_cost_usd,
                    payload.baseline_hourly_usd,
                    1 if anomaly_alert else 0,
                    1 if payload.late_stream_flush else 0,
                    stripe_event_id,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            # Immutable billing ledger entry (DELETE on meter never refunds ledger)
            conn.execute(
                """
                INSERT INTO jervis_world_chargeback_ledger_f64 (
                    id, tenant_id, meter_id, repo_slug,
                    total_tokens, total_cost_usd, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    tenant_id,
                    rec_id,
                    payload.repo_slug.strip(),
                    total_tokens,
                    total_cost_usd,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_chargeback_meter_f64 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def ledger_summary(self, tenant_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS entries,
                       COALESCE(SUM(total_tokens), 0) AS total_tokens,
                       COALESCE(SUM(total_cost_usd), 0.0) AS total_cost_usd
                FROM jervis_world_chargeback_ledger_f64
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()
            assert row is not None
            return {
                "tenant_id": tenant_id,
                "ledger_entries": int(row["entries"]),
                "immutable_total_tokens": int(row["total_tokens"]),
                "immutable_total_cost_usd": round(float(row["total_cost_usd"]), 6),
            }

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_chargeback_meter_f64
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
                SELECT * FROM jervis_world_chargeback_meter_f64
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
        payload: ChargebackMeterUpdateRequest,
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
                SELECT * FROM jervis_world_chargeback_meter_f64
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
                UPDATE jervis_world_chargeback_meter_f64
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
                "SELECT * FROM jervis_world_chargeback_meter_f64 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_chargeback_meter_f64
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
