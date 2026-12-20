"""R38-F49: Real-Time Token FinOps & Hard Caps.

Provides per-tenant/scope soft and hard USD/token caps backed by an immutable
append-only spend ledger (`jervis_world_finops_spend_ledger_f49`). Deleting a
budget policy NEVER refunds or deletes recorded spend in the immutable ledger.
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

EVENT_TYPE_F49 = "com.kestrel.r38.real_time_token_finops_hard_caps.v1"


class FinOpsCapCreateRequest(BaseModel):
    """Create a real-time FinOps soft/hard cap policy for a tenant scope."""

    scope_tag: str = Field(..., min_length=2, max_length=64)
    soft_cap_usd: float = Field(..., gt=0.0, le=1000000.0)
    hard_cap_usd: float = Field(..., gt=0.0, le=1000000.0)
    token_limit: int = Field(..., ge=100, le=1000000000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FinOpsChargeRequest(BaseModel):
    """Record an immutable token + USD charge against a tenant scope."""

    scope_tag: str = Field(..., min_length=2, max_length=64)
    tokens_used: int = Field(..., ge=1, le=50000000)
    cost_usd: float = Field(..., gt=0.0, le=100000.0)


class FinOpsCapUpdateRequest(BaseModel):
    """Optimistic-lock update for a FinOps cap policy."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class TokenFinOpsRepository:
    """SQLite WAL repository for R38-F49 FinOps policies + immutable spend ledger."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_finops_caps_f49 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    scope_tag TEXT NOT NULL,
                    soft_cap_usd DOUBLE PRECISION NOT NULL,
                    hard_cap_usd DOUBLE PRECISION NOT NULL,
                    token_limit INTEGER NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f49_tenant_scope
                    ON jervis_world_finops_caps_f49 (tenant_id, scope_tag)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_finops_spend_ledger_f49 (
                    ledger_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    scope_tag TEXT NOT NULL,
                    tokens_used INTEGER NOT NULL,
                    cost_usd DOUBLE PRECISION NOT NULL,
                    recorded_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f49_ledger_tenant_scope
                    ON jervis_world_finops_spend_ledger_f49
                    (tenant_id, scope_tag, recorded_at)
                """
            )

    def _ledger_totals(
        self, conn: sqlite3.Connection, tenant_id: str, scope_tag: str
    ) -> tuple[int, float]:
        row = conn.execute(
            "SELECT COALESCE(SUM(tokens_used), 0) AS total_tokens, "
            "COALESCE(SUM(cost_usd), 0.0) AS total_usd "
            "FROM jervis_world_finops_spend_ledger_f49 "
            "WHERE tenant_id = ? AND scope_tag = ?",
            (tenant_id, scope_tag),
        ).fetchone()
        assert row is not None
        return int(row["total_tokens"]), round(float(row["total_usd"]), 6)

    def _row_to_dict(
        self, conn: sqlite3.Connection, row: sqlite3.Row
    ) -> dict[str, Any]:
        spent_tokens, spent_usd = self._ledger_totals(
            conn, row["tenant_id"], row["scope_tag"]
        )
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "scope_tag": row["scope_tag"],
            "soft_cap_usd": row["soft_cap_usd"],
            "hard_cap_usd": row["hard_cap_usd"],
            "token_limit": row["token_limit"],
            "spent_tokens": spent_tokens,
            "spent_usd": spent_usd,
            "soft_cap_triggered": spent_usd >= row["soft_cap_usd"],
            "hard_cap_reached": (
                spent_usd >= row["hard_cap_usd"] or spent_tokens >= row["token_limit"]
            ),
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
        payload: FinOpsCapCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.soft_cap_usd > payload.hard_cap_usd:
            raise Batch01ValidationError("soft_cap_usd cannot exceed hard_cap_usd.")

        payload_json = canonical_json(payload.model_dump())
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_finops_caps_f49 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(conn, existing), False

            record_id = f"f49_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.scope_tag}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_finops_caps_f49 (
                    id, tenant_id, idempotency_key, scope_tag, soft_cap_usd,
                    hard_cap_usd, token_limit, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.scope_tag,
                    payload.soft_cap_usd,
                    payload.hard_cap_usd,
                    payload.token_limit,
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
                "SELECT * FROM jervis_world_finops_caps_f49 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(conn, row), True

    def record_charge(
        self, *, tenant_id: str, charge: FinOpsChargeRequest
    ) -> dict[str, Any]:
        """Atomically check hard cap and append to immutable spend ledger."""
        t0 = time.perf_counter()
        with self._lock, self._connect() as conn:
            policy = conn.execute(
                "SELECT * FROM jervis_world_finops_caps_f49 "
                "WHERE tenant_id = ? AND scope_tag = ? AND status = 'active' "
                "ORDER BY updated_at DESC LIMIT 1",
                (tenant_id, charge.scope_tag),
            ).fetchone()
            spent_tokens, spent_usd = self._ledger_totals(
                conn, tenant_id, charge.scope_tag
            )
            projected_tokens = spent_tokens + charge.tokens_used
            projected_usd = round(spent_usd + charge.cost_usd, 6)

            if policy is not None and (
                projected_usd > float(policy["hard_cap_usd"])
                or projected_tokens > int(policy["token_limit"])
            ):
                raise Batch01ConflictError(
                    f"Hard cap exceeded for scope '{charge.scope_tag}': "
                    f"projected ${projected_usd:.4f} / {projected_tokens} tokens."
                )

            ledger_id = f"led_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO jervis_world_finops_spend_ledger_f49 (
                    ledger_id, tenant_id, scope_tag, tokens_used, cost_usd, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    tenant_id,
                    charge.scope_tag,
                    charge.tokens_used,
                    charge.cost_usd,
                    time.time(),
                ),
            )
            check_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return {
                "ledger_id": ledger_id,
                "tenant_id": tenant_id,
                "scope_tag": charge.scope_tag,
                "spent_tokens": projected_tokens,
                "spent_usd": projected_usd,
                "check_latency_ms": check_ms,
                "sla_met": check_ms < 5.0,
            }

    def get_ledger_summary(self, tenant_id: str, scope_tag: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            spent_tokens, spent_usd = self._ledger_totals(conn, tenant_id, scope_tag)
        return {
            "tenant_id": tenant_id,
            "scope_tag": scope_tag,
            "spent_tokens": spent_tokens,
            "spent_usd": spent_usd,
        }

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_finops_caps_f49 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
            return [self._row_to_dict(conn, r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_finops_caps_f49 WHERE id = ?",
                (item_id,),
            ).fetchone()
            return self._row_to_dict(conn, row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: FinOpsCapUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"active", "paused", "archived"}
        if payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_finops_caps_f49 WHERE id = ?",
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
                "UPDATE jervis_world_finops_caps_f49 "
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
                "SELECT * FROM jervis_world_finops_caps_f49 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(conn, updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        """Delete cap policy ONLY — immutable spend ledger is NEVER refunded."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_finops_caps_f49 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_finops_caps_f49 WHERE id = ?",
                (item_id,),
            )
            return True
