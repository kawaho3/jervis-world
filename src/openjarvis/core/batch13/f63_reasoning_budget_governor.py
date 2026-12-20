"""R38-F63: Reasoning-Budget & Thinking Governor."""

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

EVENT_TYPE_F63 = "com.kestrel.r38.reasoning_budget_thinking_governor.v1"
_ALLOWED_STATUSES = frozenset({"bounded", "escalated", "archived"})
_TIER_RATIOS = {
    "low": 0.20,
    "medium": 0.50,
    "high": 0.85,
}
_ESCALATION_MAP = {
    "low": "medium",
    "medium": "high",
    "high": "high",
}


class ReasoningBudgetRequest(BaseModel):
    model_id: str = Field(..., min_length=1, max_length=128)
    complexity_score: float = Field(..., ge=0.0, le=1.0)
    confidence_score: float = Field(default=0.85, ge=0.0, le=1.0)
    max_budget_tokens: int = Field(default=8192, ge=256, le=128000)


class ReasoningBudgetUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ReasoningBudgetGovernorRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_reasoning_governor_f63 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    complexity_score DOUBLE PRECISION NOT NULL,
                    confidence_score DOUBLE PRECISION NOT NULL,
                    base_effort TEXT NOT NULL,
                    effective_effort TEXT NOT NULL,
                    max_budget_tokens INTEGER NOT NULL,
                    thinking_token_cap INTEGER NOT NULL,
                    estimated_spend_reduction_pct DOUBLE PRECISION NOT NULL,
                    classify_latency_ms DOUBLE PRECISION NOT NULL,
                    auto_escalated INTEGER NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f63_tenant_model
                    ON jervis_world_reasoning_governor_f63
                    (tenant_id, model_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "model_id": row["model_id"],
            "complexity_score": row["complexity_score"],
            "confidence_score": row["confidence_score"],
            "base_effort": row["base_effort"],
            "effective_effort": row["effective_effort"],
            "max_budget_tokens": row["max_budget_tokens"],
            "thinking_token_cap": row["thinking_token_cap"],
            "estimated_spend_reduction_pct": row["estimated_spend_reduction_pct"],
            "classify_latency_ms": row["classify_latency_ms"],
            "auto_escalated": bool(row["auto_escalated"]),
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
        payload: ReasoningBudgetRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        model_id = payload.model_id.strip()
        if not model_id:
            raise Batch01ValidationError("model_id must not be empty.")

        safe_payload = {
            "model_id": model_id,
            "complexity_score": payload.complexity_score,
            "confidence_score": payload.confidence_score,
            "max_budget_tokens": payload.max_budget_tokens,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_reasoning_governor_f63 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            classify_start = time.perf_counter()
            if payload.complexity_score < 0.35:
                base_effort = "low"
            elif payload.complexity_score < 0.70:
                base_effort = "medium"
            else:
                base_effort = "high"

            if payload.confidence_score < 0.70 and base_effort != "high":
                effective_effort = _ESCALATION_MAP[base_effort]
                auto_escalated = True
                status = "escalated"
                self._degraded_tenants.add(tenant_id)
                self.circuit_breaker.record_failure(tenant_id)
            else:
                effective_effort = base_effort
                auto_escalated = False
                status = "bounded"
                self._degraded_tenants.discard(tenant_id)
                self.circuit_breaker.record_success(tenant_id)

            tier_cap = int(payload.max_budget_tokens * _TIER_RATIOS[effective_effort])
            thinking_token_cap = min(payload.max_budget_tokens, tier_cap)
            estimated_spend_reduction_pct = round(
                max(
                    0.0,
                    (1.0 - thinking_token_cap / payload.max_budget_tokens) * 100.0,
                ),
                2,
            )
            classify_latency_ms = round(
                (time.perf_counter() - classify_start) * 1000.0, 4
            )

            record_id = f"f63_{uuid.uuid4().hex[:16]}"
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{model_id}:{base_effort}:"
                f"{effective_effort}:{thinking_token_cap}:{status}:"
                f"{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_reasoning_governor_f63 (
                    id, tenant_id, idempotency_key, model_id,
                    complexity_score, confidence_score, base_effort,
                    effective_effort, max_budget_tokens, thinking_token_cap,
                    estimated_spend_reduction_pct, classify_latency_ms,
                    auto_escalated, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    model_id,
                    payload.complexity_score,
                    payload.confidence_score,
                    base_effort,
                    effective_effort,
                    payload.max_budget_tokens,
                    thinking_token_cap,
                    estimated_spend_reduction_pct,
                    classify_latency_ms,
                    1 if auto_escalated else 0,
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
                "SELECT * FROM jervis_world_reasoning_governor_f63 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(
        self,
        item_id: str,
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            if tenant_id is None:
                row = conn.execute(
                    "SELECT * FROM jervis_world_reasoning_governor_f63 WHERE id = ?",
                    (item_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM jervis_world_reasoning_governor_f63 "
                    "WHERE id = ? AND tenant_id = ?",
                    (item_id, tenant_id),
                ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_reasoning_governor_f63 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ReasoningBudgetUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_reasoning_governor_f63 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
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
                "UPDATE jervis_world_reasoning_governor_f63 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_reasoning_governor_f63 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_reasoning_governor_f63 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return cursor.rowcount > 0
