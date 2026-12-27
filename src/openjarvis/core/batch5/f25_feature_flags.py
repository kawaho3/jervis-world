"""R38-F25: R16 Feature Flags & Controlled Rollout SDK.

Implements deterministic SHA-256 sticky bucketing across 10,000 basis points
(0.00% - 99.99%), controlled rollout percentage evaluation, explicit override
rules, and < 2ms local evaluation SLA tracking.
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
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    database_for,
)

EVENT_TYPE_F25 = "com.kestrel.r38.r16_feature_flags_controlled_rollout_sdk.v1"
MAX_EVAL_LATENCY_MS = 2.0


class FeatureFlagEvalCreateRequest(BaseModel):
    """Create request evaluating and persisting a sticky flag assignment."""

    flag_key: str = Field(..., min_length=2, max_length=120)
    subject_key: str = Field(..., min_length=1, max_length=160)
    rollout_pct: float = Field(..., ge=0.0, le=100.0)
    variants: list[str] = Field(
        default_factory=lambda: ["control", "treatment"], min_length=2, max_length=10
    )
    force_variant: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FeatureFlagEvalUpdateRequest(BaseModel):
    """Optimistic-lock rollout adjustment or status update."""

    expected_version: int = Field(..., ge=1)
    rollout_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)


def evaluate_sticky_bucket(
    *,
    tenant_id: str,
    flag_key: str,
    subject_key: str,
    rollout_pct: float,
    variants: list[str],
    force_variant: str | None = None,
) -> tuple[float, str, float]:
    """Deterministically bucket a subject using SHA-256 (0.00..99.99)."""
    if (
        len(variants) < 2
        or len(set(variants)) != len(variants)
        or any(not v.strip() or v.strip() != v for v in variants)
    ):
        raise Batch01ValidationError("Require distinct nonblank variant names")
    if not flag_key.strip() or not subject_key.strip() or not 0 <= rollout_pct <= 100:
        raise Batch01ValidationError("Invalid flag, subject or percentage")
    t0 = time.perf_counter()
    # Preserve existing assignments for ordinary keys. Length ambiguity in
    # colon-delimited names otherwise aliases two different assignments.
    parts = (tenant_id, flag_key, subject_key)
    material = (
        ":".join(parts)
        if not any(":" in part for part in parts)
        else "v2:" + canonical_json(list(parts))
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    bucket_value = round((int(digest[:8], 16) % 10_000) / 100.0, 2)

    if force_variant is not None:
        if force_variant not in variants:
            raise Batch01ValidationError(
                f"force_variant '{force_variant}' is not in variants {variants}."
            )
        assigned = force_variant
    elif bucket_value < rollout_pct:
        treatment_variants = variants[1:]
        idx = int(digest[8:16], 16) % len(treatment_variants)
        assigned = treatment_variants[idx]
    else:
        assigned = variants[0]

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return bucket_value, assigned, elapsed_ms


class FeatureFlagRepository:
    """SQLite WAL-backed repository for R38-F25 experiment assignments."""

    def __init__(self, db_path: RepositoryDatabase | str) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        self._degraded_tenants: set[str] = set()
        self.circuit_breaker = SlidingWindowCircuitBreaker()
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._db.transaction("platform:schema") as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_experiment_assignments_f25 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    flag_key TEXT NOT NULL,
                    subject_key TEXT NOT NULL,
                    rollout_pct DOUBLE PRECISION NOT NULL,
                    bucket_value DOUBLE PRECISION NOT NULL,
                    assigned_variant TEXT NOT NULL,
                    eval_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    sla_met INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f25_tenant_updated
                    ON jervis_world_experiment_assignments_f25
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "flag_key": row["flag_key"],
            "subject_key": row["subject_key"],
            "rollout_pct": row["rollout_pct"],
            "bucket_value": row["bucket_value"],
            "assigned_variant": row["assigned_variant"],
            "eval_latency_ms": row["eval_latency_ms"],
            "sla_met": bool(row["sla_met"]),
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
        payload: FeatureFlagEvalCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._db.transaction(f"f25:{tenant_id}") as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            bucket_val, assigned_variant, eval_ms = evaluate_sticky_bucket(
                tenant_id=tenant_id,
                flag_key=payload.flag_key,
                subject_key=payload.subject_key,
                rollout_pct=payload.rollout_pct,
                variants=payload.variants,
                force_variant=payload.force_variant,
            )
            sla_met = 1 if eval_ms < MAX_EVAL_LATENCY_MS else 0
            record_id = f"f25_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{assigned_variant}:{bucket_val}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_experiment_assignments_f25 (
                    id, tenant_id, idempotency_key, flag_key, subject_key,
                    rollout_pct, bucket_value, assigned_variant,
                    eval_latency_ms, sla_met, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.flag_key,
                    payload.subject_key,
                    payload.rollout_pct,
                    bucket_val,
                    assigned_variant,
                    eval_ms,
                    sla_met,
                    "assigned",
                    1,
                    canonical_json(
                        {
                            "variants": payload.variants,
                            "metadata": payload.metadata,
                            "force_variant": payload.force_variant,
                        }
                    ),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: FeatureFlagEvalUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"assigned", "rolled_back", "promoted", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._db.transaction(f"f25:{tenant_id}") as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 WHERE id = ?",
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

            new_status = payload.status or row["status"]
            if row["status"] == "archived":
                raise Batch01ValidationError("Archived assignments cannot be changed.")
            new_rollout = (
                payload.rollout_pct
                if payload.rollout_pct is not None
                else float(row["rollout_pct"])
            )
            stored_payload = json.loads(row["payload_json"])
            variants = stored_payload.get("variants", ["control", "treatment"])
            if new_status == "archived":
                if payload.rollout_pct is not None:
                    raise Batch01ValidationError("Archiving cannot adjust rollout.")
                bucket_val = float(row["bucket_value"])
                assigned_variant = row["assigned_variant"]
                eval_ms = float(row["eval_latency_ms"])
            else:
                force_variant = stored_payload.get("force_variant")
                if new_status in {"rolled_back", "promoted"}:
                    target = 0.0 if new_status == "rolled_back" else 100.0
                    if (
                        payload.rollout_pct is not None
                        and payload.rollout_pct != target
                    ):
                        raise Batch01ValidationError(
                            f"{new_status} requires rollout_pct={target:g}."
                        )
                    new_rollout = target
                    # Lifecycle actions take priority over a subject override.
                    force_variant = None
                bucket_val, assigned_variant, eval_ms = evaluate_sticky_bucket(
                    tenant_id=tenant_id,
                    flag_key=row["flag_key"],
                    subject_key=row["subject_key"],
                    rollout_pct=new_rollout,
                    variants=variants,
                    force_variant=force_variant,
                )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{assigned_variant}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_experiment_assignments_f25 "
                "SET rollout_pct = ?, bucket_value = ?, assigned_variant = ?, "
                "eval_latency_ms = ?, sla_met = ?, status = ?, version = ?, "
                "audit_checksum = ?, updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_rollout,
                    bucket_val,
                    assigned_variant,
                    eval_ms,
                    int(eval_ms < MAX_EVAL_LATENCY_MS),
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_experiment_assignments_f25 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._db.transaction(f"f25:{tenant_id}") as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_experiment_assignments_f25 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_experiment_assignments_f25 WHERE id = ?",
                (item_id,),
            )
            return True
