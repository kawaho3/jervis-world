"""R38-F75: Automated Prompt-to-Skill Distillation."""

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

EVENT_TYPE_F75 = "com.kestrel.r38.automated_prompt_to_skill_distillation.v1"
_ALLOWED_STATUSES = frozenset(
    {"promoted_lora", "holdout_rejected", "below_parity", "archived"}
)


class SkillDistillationRequest(BaseModel):
    skill_name: str = Field(..., min_length=2, max_length=128)
    teacher_model: str = Field(
        default="claude-3-7-sonnet", min_length=2, max_length=128
    )
    student_model: str = Field(default="qwen3-8b-lora", min_length=2, max_length=128)
    train_score_pct: float = Field(..., ge=0.0, le=100.0)
    holdout_score_pct: float = Field(..., ge=0.0, le=100.0)
    teacher_parity_pct: float = Field(..., ge=0.0, le=100.0)
    cost_reduction_pct: float = Field(default=90.0, ge=0.0, le=99.9)
    tenant_owned_weights: bool = True


class SkillDistillationUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SkillDistillationRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_skill_distill_f75 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    skill_name TEXT NOT NULL,
                    teacher_model TEXT NOT NULL,
                    student_model TEXT NOT NULL,
                    train_score_pct DOUBLE PRECISION NOT NULL,
                    holdout_score_pct DOUBLE PRECISION NOT NULL,
                    teacher_parity_pct DOUBLE PRECISION NOT NULL,
                    parity_sla_met INTEGER NOT NULL DEFAULT 1,
                    overfit_detected INTEGER NOT NULL DEFAULT 0,
                    cost_reduction_pct DOUBLE PRECISION NOT NULL,
                    tenant_owned_weights INTEGER NOT NULL DEFAULT 1,
                    weights_sha256 TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f75_tenant_skill
                    ON jervis_world_skill_distill_f75
                    (tenant_id, skill_name, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "skill_name": row["skill_name"],
            "teacher_model": row["teacher_model"],
            "student_model": row["student_model"],
            "train_score_pct": row["train_score_pct"],
            "holdout_score_pct": row["holdout_score_pct"],
            "teacher_parity_pct": row["teacher_parity_pct"],
            "parity_sla_met": bool(row["parity_sla_met"]),
            "overfit_detected": bool(row["overfit_detected"]),
            "cost_reduction_pct": row["cost_reduction_pct"],
            "tenant_owned_weights": bool(row["tenant_owned_weights"]),
            "weights_sha256": row["weights_sha256"],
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
        payload: SkillDistillationRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.tenant_owned_weights:
            raise Batch01ValidationError("Tenant-owned LoRA weights policy violated.")

        overfit_detected = (payload.train_score_pct - payload.holdout_score_pct) > 5.0
        parity_sla_met = payload.teacher_parity_pct >= 92.0 and not overfit_detected
        if overfit_detected:
            status = "holdout_rejected"
        elif not parity_sla_met:
            status = "below_parity"
        else:
            status = "promoted_lora"

        weights_sha256 = hashlib.sha256(
            f"{tenant_id}:{payload.skill_name}:{payload.student_model}:{payload.teacher_parity_pct}".encode(
                "utf-8"
            )
        ).hexdigest()

        safe_payload = {
            "skill_name": payload.skill_name.strip(),
            "teacher_model": payload.teacher_model.strip(),
            "student_model": payload.student_model.strip(),
            "train_score_pct": payload.train_score_pct,
            "holdout_score_pct": payload.holdout_score_pct,
            "teacher_parity_pct": payload.teacher_parity_pct,
            "parity_sla_met": parity_sla_met,
            "overfit_detected": overfit_detected,
            "cost_reduction_pct": payload.cost_reduction_pct,
            "tenant_owned_weights": True,
            "weights_sha256": weights_sha256,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_skill_distill_f75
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
            rec_id = f"f75_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_skill_distill_f75 (
                    id, tenant_id, idempotency_key, skill_name, teacher_model,
                    student_model, train_score_pct, holdout_score_pct,
                    teacher_parity_pct, parity_sla_met, overfit_detected,
                    cost_reduction_pct, tenant_owned_weights, weights_sha256,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.skill_name.strip(),
                    payload.teacher_model.strip(),
                    payload.student_model.strip(),
                    payload.train_score_pct,
                    payload.holdout_score_pct,
                    payload.teacher_parity_pct,
                    1 if parity_sla_met else 0,
                    1 if overfit_detected else 0,
                    payload.cost_reduction_pct,
                    weights_sha256,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_skill_distill_f75 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_skill_distill_f75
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
                SELECT * FROM jervis_world_skill_distill_f75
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
        payload: SkillDistillationUpdateRequest,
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
                SELECT * FROM jervis_world_skill_distill_f75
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
                UPDATE jervis_world_skill_distill_f75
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
                "SELECT * FROM jervis_world_skill_distill_f75 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_skill_distill_f75
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
