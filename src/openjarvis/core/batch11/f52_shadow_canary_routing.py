"""R38-F52: Speculative & Shadow Canary Routing (Part of #16)."""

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

EVENT_TYPE_F52 = "com.kestrel.r38.speculative_shadow_canary_routing.v1"
FEATURE_ID_F52 = "R38-F52"
TABLE_NAME_F52 = "jervis_world_shadow_canary_f52"
MAX_SAMPLE_RATE = 0.05
MAX_OVERHEAD_PCT = 1.0
ALLOWED_STATUSES = frozenset({"shadowing", "promoted", "held", "rejected", "archived"})


class ShadowCanaryCreateRequest(BaseModel):
    """Create a speculative/shadow canary routing evaluation."""

    baseline_model: str = Field(..., min_length=2, max_length=128)
    canary_model: str = Field(..., min_length=2, max_length=128)
    sample_rate: float = Field(default=0.02)
    baseline_score: float = Field(..., ge=0.0, le=1.0)
    canary_score: float = Field(..., ge=0.0, le=1.0)
    sample_size: int = Field(default=100, ge=1, le=10_000_000)
    overhead_pct: float = Field(default=0.4, ge=0.0, le=100.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ShadowCanaryUpdateRequest(BaseModel):
    """Optimistic-lock update for a shadow canary evaluation record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def validate_sample_rate(sample_rate: float) -> None:
    """Enforce strict 0.0 < sample_rate <= 0.05 (max 5% shadow traffic cap)."""
    if not math.isfinite(sample_rate) or not (0.0 < sample_rate <= MAX_SAMPLE_RATE):
        raise Batch01ValidationError(
            f"sample_rate must satisfy 0.0 < sample_rate <= {MAX_SAMPLE_RATE} "
            f"(got {sample_rate})."
        )


def compute_bayesian_win_prob(
    baseline_score: float,
    canary_score: float,
    sample_size: int,
) -> float:
    """Compute deterministic logistic/Bayesian win probability."""
    delta = canary_score - baseline_score
    z = delta * math.sqrt(max(1, sample_size))
    z_clamped = max(-50.0, min(50.0, z))
    return round(1.0 / (1.0 + math.exp(-z_clamped)), 6)


def compute_promotion_verdict(bayesian_win_prob: float) -> str:
    """Derive deterministic promotion verdict from Bayesian win probability."""
    if bayesian_win_prob >= 0.95:
        return "promote"
    if bayesian_win_prob >= 0.5:
        return "hold"
    return "reject"


def is_overhead_sla_compliant(overhead_pct: float) -> bool:
    """Return True when shadow overhead strictly stays below 1.0% SLA."""
    return math.isfinite(overhead_pct) and 0.0 <= overhead_pct < MAX_OVERHEAD_PCT


class ShadowCanaryRoutingRepository:
    """SQLite WAL repository for R38-F52 shadow canary routing evaluations."""

    def __init__(self, db_path: str) -> None:
        self._db_path = str(db_path)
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
                CREATE TABLE IF NOT EXISTS jervis_world_shadow_canary_f52 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    baseline_model TEXT NOT NULL,
                    canary_model TEXT NOT NULL,
                    sample_rate DOUBLE PRECISION NOT NULL,
                    baseline_score DOUBLE PRECISION NOT NULL,
                    canary_score DOUBLE PRECISION NOT NULL,
                    bayesian_win_prob DOUBLE PRECISION NOT NULL,
                    overhead_pct DOUBLE PRECISION NOT NULL,
                    promotion_verdict TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f52_tenant_updated
                    ON jervis_world_shadow_canary_f52 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        overhead_pct = float(row["overhead_pct"])
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "baseline_model": row["baseline_model"],
            "canary_model": row["canary_model"],
            "sample_rate": float(row["sample_rate"]),
            "baseline_score": float(row["baseline_score"]),
            "canary_score": float(row["canary_score"]),
            "bayesian_win_prob": float(row["bayesian_win_prob"]),
            "overhead_pct": overhead_pct,
            "overhead_sla_met": is_overhead_sla_compliant(overhead_pct),
            "promotion_verdict": row["promotion_verdict"],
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
        payload: ShadowCanaryCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        """Persist a new shadow canary run with idempotency and SLA evaluation."""
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.baseline_model.strip() or not payload.canary_model.strip():
            raise Batch01ValidationError(
                "baseline_model and canary_model must not be empty."
            )
        validate_sample_rate(payload.sample_rate)
        if not math.isfinite(payload.overhead_pct) or payload.overhead_pct < 0.0:
            raise Batch01ValidationError("overhead_pct must be finite and >= 0.0.")

        win_prob = compute_bayesian_win_prob(
            payload.baseline_score,
            payload.canary_score,
            payload.sample_size,
        )
        verdict = compute_promotion_verdict(win_prob)
        sla_met = is_overhead_sla_compliant(payload.overhead_pct)

        payload_dict = payload.model_dump()
        payload_dict["bayesian_win_prob"] = win_prob
        payload_dict["promotion_verdict"] = verdict
        payload_dict["overhead_sla_met"] = sla_met
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_shadow_canary_f52 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f52_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.canary_model}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_shadow_canary_f52 (
                    id, tenant_id, idempotency_key, baseline_model, canary_model,
                    sample_rate, baseline_score, canary_score, bayesian_win_prob,
                    overhead_pct, promotion_verdict, status, version, payload_json,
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
                    payload.baseline_model,
                    payload.canary_model,
                    payload.sample_rate,
                    payload.baseline_score,
                    payload.canary_score,
                    win_prob,
                    payload.overhead_pct,
                    verdict,
                    "shadowing",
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
                "SELECT * FROM jervis_world_shadow_canary_f52 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """List shadow canary evaluations scoped to tenant_id."""
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_shadow_canary_f52 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        """Fetch a single shadow canary evaluation by primary key."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_shadow_canary_f52 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ShadowCanaryUpdateRequest,
    ) -> dict[str, Any] | None:
        """Update evaluation status with tenant check and optimistic locking."""
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_shadow_canary_f52 WHERE id = ?",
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
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_shadow_canary_f52 "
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
                "SELECT * FROM jervis_world_shadow_canary_f52 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        """Delete a shadow canary record after verifying tenant ownership."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_shadow_canary_f52 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_shadow_canary_f52 WHERE id = ?",
                (item_id,),
            )
            return True
