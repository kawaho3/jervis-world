"""R38-F79: Open-Weight AI Model Research & Licensing Audit."""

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

EVENT_TYPE_F79 = "com.kestrel.r38.open_weight_ai_model_research_licensing_audit.v1"
_ALLOWED_STATUSES = frozenset({"approved", "quarantined", "deprecated", "archived"})
_COMMERCIAL_SAFE_LICENSES = frozenset({"apache-2.0", "mit"})
_HARDWARE_COMBOS = frozenset({"budget_a40", "balanced_2x_l40s", "enterprise_h100_h200"})
_QUARANTINED_TRAPS = (
    "llama 4",
    "llama-4",
    "qwen3.8-max",
    "flash-next",
    "kimi k3.1",
    "kimi-k3.1",
    "gemma 3",
    "gemma-3",
)


class OpenWeightAuditRequest(BaseModel):
    model_name: str = Field(..., min_length=2, max_length=128)
    weight_license: str = Field(..., min_length=2, max_length=64)
    hardware_combo: str = Field(default="balanced_2x_l40s", min_length=2, max_length=64)
    vram_gb: float = Field(..., ge=0.5, le=2048.0)
    blended_cost_per_1m_usd: float = Field(default=0.08, ge=0.0, le=50.0)


class OpenWeightAuditUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class OpenWeightLicensingAuditRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_openweight_audit_f79 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    weight_license TEXT NOT NULL,
                    hardware_combo TEXT NOT NULL,
                    vram_gb DOUBLE PRECISION NOT NULL,
                    blended_cost_per_1m_usd DOUBLE PRECISION NOT NULL,
                    commercial_safe INTEGER NOT NULL DEFAULT 1,
                    quarantined_trap INTEGER NOT NULL DEFAULT 0,
                    economics_sla_met INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f79_tenant_model
                    ON jervis_world_openweight_audit_f79
                    (tenant_id, model_name, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "model_name": row["model_name"],
            "weight_license": row["weight_license"],
            "hardware_combo": row["hardware_combo"],
            "vram_gb": row["vram_gb"],
            "blended_cost_per_1m_usd": row["blended_cost_per_1m_usd"],
            "commercial_safe": bool(row["commercial_safe"]),
            "quarantined_trap": bool(row["quarantined_trap"]),
            "economics_sla_met": bool(row["economics_sla_met"]),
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
        payload: OpenWeightAuditRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        combo = payload.hardware_combo.strip().lower()
        if combo not in _HARDWARE_COMBOS:
            raise Batch01ValidationError(
                f"Invalid hardware_combo '{payload.hardware_combo}'. "
                f"Allowed: {sorted(_HARDWARE_COMBOS)}."
            )

        model_clean = payload.model_name.strip()
        model_lower = model_clean.lower()
        license_clean = payload.weight_license.strip()
        license_lower = license_clean.lower()

        is_trap_name = any(trap in model_lower for trap in _QUARANTINED_TRAPS)
        is_safe_license = license_lower in _COMMERCIAL_SAFE_LICENSES
        quarantined_trap = is_trap_name or not is_safe_license
        commercial_safe = not quarantined_trap
        economics_sla_met = payload.blended_cost_per_1m_usd <= 0.11
        status = "quarantined" if quarantined_trap else "approved"

        safe_payload = {
            "model_name": model_clean,
            "weight_license": license_clean,
            "hardware_combo": combo,
            "vram_gb": payload.vram_gb,
            "blended_cost_per_1m_usd": payload.blended_cost_per_1m_usd,
            "commercial_safe": commercial_safe,
            "quarantined_trap": quarantined_trap,
            "economics_sla_met": economics_sla_met,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_openweight_audit_f79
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
            rec_id = f"f79_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_openweight_audit_f79 (
                    id, tenant_id, idempotency_key, model_name, weight_license,
                    hardware_combo, vram_gb, blended_cost_per_1m_usd,
                    commercial_safe, quarantined_trap, economics_sla_met,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    model_clean,
                    license_clean,
                    combo,
                    payload.vram_gb,
                    payload.blended_cost_per_1m_usd,
                    1 if commercial_safe else 0,
                    1 if quarantined_trap else 0,
                    1 if economics_sla_met else 0,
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
                "SELECT * FROM jervis_world_openweight_audit_f79 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_openweight_audit_f79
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
                SELECT * FROM jervis_world_openweight_audit_f79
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
        payload: OpenWeightAuditUpdateRequest,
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
                SELECT * FROM jervis_world_openweight_audit_f79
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
                UPDATE jervis_world_openweight_audit_f79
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
                "SELECT * FROM jervis_world_openweight_audit_f79 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_openweight_audit_f79
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
