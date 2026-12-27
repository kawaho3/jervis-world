"""R38-F15: Automated Contract, Load & Regression CI Suite.

Implements a hermetic contract, load, and regression quality gate evaluator
that computes exact P95 latency, error rate, pass rate, and fail-closed
PASS/FAIL gate verdicts persisted in SQLite WAL with SHA-256 audit checksums,
idempotency, optimistic locking, and per-tenant rate limiting / circuit breaking.
"""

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

EVENT_TYPE_F15 = "com.kestrel.r38.automated_contract_load_regression_ci_suite.v1"


class QualityCheckCase(BaseModel):
    """Single contract, load, or regression check result."""

    case_id: str = Field(..., min_length=2, max_length=120)
    category: str = Field(..., pattern="^(contract|load|regression)$")
    passed: bool
    latency_ms: float = Field(..., ge=0.0, le=600_000.0)
    is_error: bool = False


class CIQualityGateCreateRequest(BaseModel):
    """Create request for an R38-F15 CI quality gate evaluation snapshot."""

    suite_name: str = Field(..., min_length=2, max_length=120)
    commit_sha: str = Field(..., min_length=7, max_length=64)
    max_p95_latency_ms: float = Field(default=500.0, ge=1.0, le=600_000.0)
    max_error_rate: float = Field(default=0.01, ge=0.0, le=1.0)
    min_pass_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    cases: list[QualityCheckCase] = Field(..., min_length=1, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CIQualityGateUpdateRequest(BaseModel):
    """Optimistic-lock update request for an R38-F15 quality gate snapshot."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    metadata: dict[str, Any] | None = None


def compute_p95(latencies: list[float]) -> float:
    """Compute nearest-rank P95 latency deterministically."""
    if not latencies:
        return 0.0
    ordered = sorted(latencies)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return round(ordered[rank - 1], 4)


def evaluate_ci_quality_gate(
    payload: CIQualityGateCreateRequest,
) -> dict[str, Any]:
    """Evaluate contract, load, and regression cases fail-closed."""
    total_cases = len(payload.cases)
    passed_cases = sum(1 for c in payload.cases if c.passed)
    error_cases = sum(1 for c in payload.cases if c.is_error or not c.passed)
    pass_rate = round(passed_cases / float(total_cases), 6)
    error_rate = round(error_cases / float(total_cases), 6)
    p95_latency_ms = compute_p95([c.latency_ms for c in payload.cases])

    reasons: list[str] = []
    if pass_rate < payload.min_pass_rate:
        reasons.append(
            f"pass_rate {pass_rate:.4f} < min_pass_rate {payload.min_pass_rate:.4f}"
        )
    if error_rate > payload.max_error_rate:
        reasons.append(
            f"error_rate {error_rate:.4f} > max_error_rate {payload.max_error_rate:.4f}"
        )
    if p95_latency_ms > payload.max_p95_latency_ms:
        reasons.append(
            f"p95_latency_ms {p95_latency_ms:.2f} > "
            f"max_p95_latency_ms {payload.max_p95_latency_ms:.2f}"
        )

    gate_verdict = "PASS" if not reasons else "FAIL"
    return {
        "total_cases": total_cases,
        "passed_cases": passed_cases,
        "failed_cases": total_cases - passed_cases,
        "pass_rate": pass_rate,
        "error_rate": error_rate,
        "p95_latency_ms": p95_latency_ms,
        "gate_verdict": gate_verdict,
        "failure_reasons": reasons,
    }


class CIQualitySuiteRepository:
    """SQLite WAL-backed repository for R38-F15 CI quality snapshots."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_ci_quality_snapshots_f15 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    suite_name TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    total_cases INTEGER NOT NULL DEFAULT 0,
                    passed_cases INTEGER NOT NULL DEFAULT 0,
                    pass_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    p95_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    error_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    gate_verdict TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f15_tenant_updated
                    ON jervis_world_ci_quality_snapshots_f15
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "suite_name": row["suite_name"],
            "commit_sha": row["commit_sha"],
            "total_cases": row["total_cases"],
            "passed_cases": row["passed_cases"],
            "pass_rate": row["pass_rate"],
            "p95_latency_ms": row["p95_latency_ms"],
            "error_rate": row["error_rate"],
            "gate_verdict": row["gate_verdict"],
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
        payload: CIQualityGateCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_ci_quality_snapshots_f15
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

            evaluation = evaluate_ci_quality_gate(payload)
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if evaluation["gate_verdict"] == "FAIL":
                self._degraded_tenants.add(tenant_id)
                self.circuit_breaker.record_failure(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
                self.circuit_breaker.record_success(tenant_id)

            record_id = f"f15_{uuid.uuid4().hex[:16]}"
            now = time.time()
            stored_payload = {**payload_dict, "evaluation": evaluation}
            stored_json = canonical_json(stored_payload)
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}:{evaluation['gate_verdict']}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_ci_quality_snapshots_f15 (
                    id, tenant_id, idempotency_key, suite_name, commit_sha,
                    total_cases, passed_cases, pass_rate, p95_latency_ms,
                    error_rate, gate_verdict, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.suite_name,
                    payload.commit_sha,
                    evaluation["total_cases"],
                    evaluation["passed_cases"],
                    evaluation["pass_rate"],
                    evaluation["p95_latency_ms"],
                    evaluation["error_rate"],
                    evaluation["gate_verdict"],
                    "passed" if evaluation["gate_verdict"] == "PASS" else "failed",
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
                "SELECT * FROM jervis_world_ci_quality_snapshots_f15 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_ci_quality_snapshots_f15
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
                "SELECT * FROM jervis_world_ci_quality_snapshots_f15 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: CIQualityGateUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"passed", "failed", "archived", "acknowledged"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                (
                    f"Invalid status '{payload.status}'. "
                    f"Allowed: {sorted(allowed_statuses)}."
                )
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_ci_quality_snapshots_f15 WHERE id = ?",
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
            new_version = int(row["version"]) + 1
            now = time.time()
            new_json = canonical_json(current_payload)
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                UPDATE jervis_world_ci_quality_snapshots_f15
                SET status = ?, version = ?, payload_json = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND version = ?
                """,
                (
                    new_status,
                    new_version,
                    new_json,
                    new_checksum,
                    now,
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_ci_quality_snapshots_f15 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                (
                    "SELECT tenant_id "
                    "FROM jervis_world_ci_quality_snapshots_f15 "
                    "WHERE id = ?"
                ),
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_ci_quality_snapshots_f15 WHERE id = ?",
                (item_id,),
            )
            return True
