"""R38-F67: EU AI Act & Compliance Evidence Pack."""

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

EVENT_TYPE_F67 = "com.kestrel.r38.eu_ai_act_compliance_evidence_pack.v1"

ALLOWED_RISK_TIERS = frozenset({"minimal", "limited", "high"})
ALLOWED_STATUSES = frozenset({"regulator_ready", "superseded", "archived"})


class EuAiActPackRequest(BaseModel):
    model_id: str
    risk_tier: str = "limited"
    template_version: str = "2026.2"
    intended_purpose: str
    training_data_summary: str
    human_oversight_protocol: str
    dlp_incidents_blocked: int = Field(default=0, ge=0)
    risk_log_entries: int = Field(default=1, ge=0)


class EuAiActPackUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class EuAiActEvidencePackRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_eu_ai_act_pack_f67 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    template_version TEXT NOT NULL,
                    dlp_incidents_blocked INTEGER NOT NULL DEFAULT 0,
                    risk_log_entries INTEGER NOT NULL DEFAULT 1,
                    audit_fields_filled_pct DOUBLE PRECISION NOT NULL,
                    regulator_ready INTEGER NOT NULL DEFAULT 1,
                    evidence_sha256 TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f67_tenant_model
                    ON jervis_world_eu_ai_act_pack_f67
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
            "risk_tier": row["risk_tier"],
            "template_version": row["template_version"],
            "dlp_incidents_blocked": int(row["dlp_incidents_blocked"]),
            "risk_log_entries": int(row["risk_log_entries"]),
            "audit_fields_filled_pct": float(row["audit_fields_filled_pct"]),
            "regulator_ready": bool(row["regulator_ready"]),
            "evidence_sha256": row["evidence_sha256"],
            "status": row["status"],
            "version": int(row["version"]),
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
        payload: EuAiActPackRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        risk_tier = payload.risk_tier.strip().lower()
        if risk_tier not in ALLOWED_RISK_TIERS:
            raise Batch01ValidationError(
                f"Unsupported risk_tier '{payload.risk_tier}'. "
                f"Allowed: {sorted(ALLOWED_RISK_TIERS)}."
            )

        required_fields = {
            "model_id": payload.model_id.strip(),
            "intended_purpose": payload.intended_purpose.strip(),
            "training_data_summary": payload.training_data_summary.strip(),
            "human_oversight_protocol": payload.human_oversight_protocol.strip(),
            "template_version": payload.template_version.strip(),
        }
        missing = [name for name, value in required_fields.items() if not value]
        if missing:
            raise Batch01ValidationError(
                f"Missing required Art. 12/50 fields: {', '.join(missing)}."
            )

        model_id = required_fields["model_id"]
        template_version = required_fields["template_version"]
        intended_purpose = required_fields["intended_purpose"]
        training_data_summary = required_fields["training_data_summary"]
        human_oversight_protocol = required_fields["human_oversight_protocol"]
        dlp_incidents_blocked = int(payload.dlp_incidents_blocked)
        risk_log_entries = int(payload.risk_log_entries)

        audit_fields_filled_pct = 100.0
        regulator_ready = True
        status = "regulator_ready"

        evidence_basis = {
            "model_id": model_id,
            "risk_tier": risk_tier,
            "template_version": template_version,
            "intended_purpose": intended_purpose,
            "training_data_summary": training_data_summary,
            "human_oversight_protocol": human_oversight_protocol,
            "dlp_incidents_blocked": dlp_incidents_blocked,
            "risk_log_entries": risk_log_entries,
            "audit_fields_filled_pct": audit_fields_filled_pct,
            "regulator_ready": regulator_ready,
        }
        evidence_sha256 = hashlib.sha256(
            canonical_json(evidence_basis).encode("utf-8")
        ).hexdigest()

        safe_payload = {
            **evidence_basis,
            "evidence_sha256": evidence_sha256,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f67_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{model_id}:{risk_tier}:"
                f"{template_version}:{evidence_sha256}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_eu_ai_act_pack_f67 (
                    id, tenant_id, idempotency_key, model_id, risk_tier,
                    template_version, dlp_incidents_blocked, risk_log_entries,
                    audit_fields_filled_pct, regulator_ready, evidence_sha256,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    model_id,
                    risk_tier,
                    template_version,
                    dlp_incidents_blocked,
                    risk_log_entries,
                    audit_fields_filled_pct,
                    1 if regulator_ready else 0,
                    evidence_sha256,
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
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: EuAiActPackUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{new_version}:{payload.status}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_eu_ai_act_pack_f67 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    record_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_eu_ai_act_pack_f67 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
