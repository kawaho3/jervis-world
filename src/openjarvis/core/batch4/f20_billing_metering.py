"""R38-F20: Stripe/Usage Metering & Self-Serve Billing.

Implements windowed usage aggregation, plan entitlement checks, overage pricing,
and an IMMUTABLE billing usage ledger in SQLite WAL where DELETE on an
entitlement record NEVER refunds prior ledger consumption.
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

EVENT_TYPE_F20 = "com.kestrel.r38.stripe_usage_metering_self_serve_billing.v1"

PLAN_LIMITS: dict[str, dict[str, int]] = {
    "free": {"unit_limit": 10_000, "overage_cents_per_1k": 0},
    "pro": {"unit_limit": 500_000, "overage_cents_per_1k": 150},
    "enterprise": {"unit_limit": 5_000_000, "overage_cents_per_1k": 90},
}


class BillingEntitlementCreateRequest(BaseModel):
    """Create request for a metered billing entitlement snapshot."""

    plan_tier: str = Field(..., pattern="^(free|pro|enterprise)$")
    meter_name: str = Field(..., min_length=2, max_length=80)
    units_consumed: int = Field(..., ge=0, le=1_000_000_000)
    stripe_customer_ref: str = Field(..., min_length=4, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BillingEntitlementUpdateRequest(BaseModel):
    """Optimistic-lock update request for a billing entitlement record."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    plan_tier: str | None = Field(default=None, pattern="^(free|pro|enterprise)$")
    metadata: dict[str, Any] | None = None


def compute_billing_metrics(
    *, plan_tier: str, units_consumed: int
) -> dict[str, int | str]:
    """Compute entitlement state, overage units, and estimated billing cents."""
    plan = PLAN_LIMITS[plan_tier]
    unit_limit = plan["unit_limit"]
    overage_units = max(0, units_consumed - unit_limit)
    if overage_units == 0:
        entitlement_state = "WITHIN_LIMIT"
        estimated_cents = 0
    elif plan_tier == "free":
        entitlement_state = "HARD_CAPPED"
        estimated_cents = 0
    else:
        entitlement_state = "OVERAGE_BILLABLE"
        blocks = (overage_units + 999) // 1000
        estimated_cents = blocks * plan["overage_cents_per_1k"]
    return {
        "unit_limit": unit_limit,
        "overage_units": overage_units,
        "estimated_amount_cents": estimated_cents,
        "entitlement_state": entitlement_state,
    }


class BillingMeteringRepository:
    """SQLite WAL-backed repository with immutable usage ledger for R38-F20."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_billing_entitlements_f20 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    meter_name TEXT NOT NULL,
                    units_consumed INTEGER NOT NULL DEFAULT 0,
                    unit_limit INTEGER NOT NULL DEFAULT 0,
                    overage_units INTEGER NOT NULL DEFAULT 0,
                    estimated_amount_cents INTEGER NOT NULL DEFAULT 0,
                    entitlement_state TEXT NOT NULL,
                    stripe_customer_ref TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f20_tenant_updated
                    ON jervis_world_billing_entitlements_f20 (tenant_id, updated_at)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_billing_usage_ledger_f20 (
                    ledger_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    entitlement_id TEXT NOT NULL,
                    meter_name TEXT NOT NULL,
                    units_consumed INTEGER NOT NULL,
                    estimated_amount_cents INTEGER NOT NULL,
                    recorded_at DOUBLE PRECISION NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f20_ledger_tenant
                    ON jervis_world_billing_usage_ledger_f20 (tenant_id, recorded_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "plan_tier": row["plan_tier"],
            "meter_name": row["meter_name"],
            "units_consumed": row["units_consumed"],
            "unit_limit": row["unit_limit"],
            "overage_units": row["overage_units"],
            "estimated_amount_cents": row["estimated_amount_cents"],
            "entitlement_state": row["entitlement_state"],
            "stripe_customer_ref": row["stripe_customer_ref"],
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
        payload: BillingEntitlementCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.stripe_customer_ref.startswith("cus_"):
            raise Batch01ValidationError("stripe_customer_ref must start with 'cus_'.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_billing_entitlements_f20 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            metrics = compute_billing_metrics(
                plan_tier=payload.plan_tier,
                units_consumed=payload.units_consumed,
            )
            record_id = f"f20_{uuid.uuid4().hex[:16]}"
            ledger_id = f"ldg_{uuid.uuid4().hex[:16]}"
            now = time.time()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if metrics["entitlement_state"] == "HARD_CAPPED":
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}:{metrics['entitlement_state']}".encode(
                    "utf-8"
                )
            ).hexdigest()
            entry_hash = hashlib.sha256(
                f"{ledger_id}:{tenant_id}:{payload.meter_name}:{payload.units_consumed}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_billing_entitlements_f20 (
                    id, tenant_id, idempotency_key, plan_tier, meter_name,
                    units_consumed, unit_limit, overage_units,
                    estimated_amount_cents, entitlement_state,
                    stripe_customer_ref, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.plan_tier,
                    payload.meter_name,
                    payload.units_consumed,
                    metrics["unit_limit"],
                    metrics["overage_units"],
                    metrics["estimated_amount_cents"],
                    metrics["entitlement_state"],
                    payload.stripe_customer_ref,
                    "active"
                    if metrics["entitlement_state"] != "HARD_CAPPED"
                    else "capped",
                    1,
                    canonical_json(payload.metadata),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            # Immutable ledger entry — deleting the entitlement never deletes this row.
            conn.execute(
                """
                INSERT INTO jervis_world_billing_usage_ledger_f20 (
                    ledger_id, tenant_id, entitlement_id, meter_name,
                    units_consumed, estimated_amount_cents, recorded_at, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    tenant_id,
                    record_id,
                    payload.meter_name,
                    payload.units_consumed,
                    metrics["estimated_amount_cents"],
                    now,
                    entry_hash,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_billing_entitlements_f20 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def ledger_totals_for_tenant(self, tenant_id: str) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS entries, "
                "COALESCE(SUM(units_consumed), 0) AS total_units, "
                "COALESCE(SUM(estimated_amount_cents), 0) AS total_cents "
                "FROM jervis_world_billing_usage_ledger_f20 WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return {
            "entries": int(row["entries"]) if row else 0,
            "total_units": int(row["total_units"]) if row else 0,
            "total_amount_cents": int(row["total_cents"]) if row else 0,
        }

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_billing_entitlements_f20 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_billing_entitlements_f20 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: BillingEntitlementUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"active", "capped", "suspended", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_billing_entitlements_f20 WHERE id = ?",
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

            new_tier = payload.plan_tier or row["plan_tier"]
            metrics = compute_billing_metrics(
                plan_tier=new_tier,
                units_consumed=int(row["units_consumed"]),
            )
            new_status = payload.status or row["status"]
            new_meta = (
                canonical_json(payload.metadata)
                if payload.metadata is not None
                else row["payload_json"]
            )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_tier}:{new_status}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_billing_entitlements_f20 "
                "SET plan_tier = ?, unit_limit = ?, overage_units = ?, "
                "estimated_amount_cents = ?, entitlement_state = ?, status = ?, "
                "version = ?, payload_json = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    new_tier,
                    metrics["unit_limit"],
                    metrics["overage_units"],
                    metrics["estimated_amount_cents"],
                    metrics["entitlement_state"],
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
                "SELECT * FROM jervis_world_billing_entitlements_f20 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_billing_entitlements_f20 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            # Intentionally does NOT delete from jervis_world_billing_usage_ledger_f20.
            conn.execute(
                "DELETE FROM jervis_world_billing_entitlements_f20 WHERE id = ?",
                (item_id,),
            )
            return True
