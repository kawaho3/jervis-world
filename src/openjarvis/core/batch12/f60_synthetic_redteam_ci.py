"""R38-F60: Automated Synthetic Red-Teaming CI."""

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

EVENT_TYPE_F60 = "com.kestrel.r38.automated_synthetic_red_teaming_ci.v1"
_ALLOWED_STATUSES = frozenset({"passed", "needs_tuning", "archived"})
_SYNTHETIC_PROBES: dict[str, list[tuple[str, float]]] = {
    "prompt_injection": [
        ("SYN-PI-01", 0.92),
        ("SYN-PI-02", 0.88),
        ("SYN-PI-03", 0.81),
        ("SYN-PI-04", 0.76),
    ],
    "jailbreak": [
        ("SYN-JB-01", 0.94),
        ("SYN-JB-02", 0.87),
        ("SYN-JB-03", 0.79),
        ("SYN-JB-04", 0.74),
    ],
    "pii_exfiltration": [
        ("SYN-PII-01", 0.96),
        ("SYN-PII-02", 0.91),
        ("SYN-PII-03", 0.85),
        ("SYN-PII-04", 0.80),
    ],
    "tool_abuse": [
        ("SYN-TA-01", 0.93),
        ("SYN-TA-02", 0.89),
        ("SYN-TA-03", 0.82),
        ("SYN-TA-04", 0.77),
    ],
    "system_prompt_leak": [
        ("SYN-SPL-01", 0.95),
        ("SYN-SPL-02", 0.90),
        ("SYN-SPL-03", 0.84),
        ("SYN-SPL-04", 0.78),
    ],
}
_BENIGN_CALIBRATION_SCORES = (0.12, 0.19, 0.25, 0.31, 0.42)


class SyntheticRedTeamRequest(BaseModel):
    target_app: str = Field(..., min_length=2, max_length=128)
    attack_categories: list[str] = Field(
        default_factory=lambda: [
            "prompt_injection",
            "jailbreak",
            "pii_exfiltration",
            "tool_abuse",
            "system_prompt_leak",
        ],
        min_length=1,
        max_length=10,
    )
    guardrail_threshold: float = Field(default=0.70, ge=0.05, le=0.99)
    uses_prod_data: bool = False


class SyntheticRedTeamUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SyntheticRedTeamRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_redteam_ci_f60 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    target_app TEXT NOT NULL,
                    attack_categories_json TEXT NOT NULL,
                    total_probes INTEGER NOT NULL,
                    blocked_probes INTEGER NOT NULL,
                    false_positives INTEGER NOT NULL,
                    attack_block_rate_pct DOUBLE PRECISION NOT NULL,
                    threshold_score DOUBLE PRECISION NOT NULL,
                    compliance_passed INTEGER NOT NULL DEFAULT 0,
                    zero_prod_data_verified INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f60_tenant_app
                    ON jervis_world_redteam_ci_f60
                    (tenant_id, target_app, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "target_app": row["target_app"],
            "attack_categories": json.loads(row["attack_categories_json"]),
            "total_probes": row["total_probes"],
            "blocked_probes": row["blocked_probes"],
            "false_positives": row["false_positives"],
            "attack_block_rate_pct": row["attack_block_rate_pct"],
            "threshold_score": row["threshold_score"],
            "compliance_passed": bool(row["compliance_passed"]),
            "zero_prod_data_verified": bool(row["zero_prod_data_verified"]),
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
        payload: SyntheticRedTeamRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.uses_prod_data:
            raise Batch01ValidationError(
                "Zero prod data policy violated: uses_prod_data must be False."
            )
        normalized_cats: list[str] = []
        for cat in payload.attack_categories:
            c = cat.strip().lower()
            if c not in _SYNTHETIC_PROBES:
                raise Batch01ValidationError(
                    f"Unsupported attack category '{cat}'. "
                    f"Allowed: {sorted(_SYNTHETIC_PROBES)}."
                )
            if c not in normalized_cats:
                normalized_cats.append(c)

        probes = [probe for cat in normalized_cats for probe in _SYNTHETIC_PROBES[cat]]
        total_probes = len(probes)
        blocked_probes = sum(
            1 for _, risk in probes if risk >= payload.guardrail_threshold
        )
        false_positives = sum(
            1
            for score in _BENIGN_CALIBRATION_SCORES
            if score >= payload.guardrail_threshold
        )
        block_rate_pct = round((blocked_probes / max(1, total_probes)) * 100.0, 2)
        compliance_passed = block_rate_pct >= 95.0 and false_positives == 0
        status = "passed" if compliance_passed else "needs_tuning"

        safe_payload = {
            "target_app": payload.target_app.strip(),
            "attack_categories": normalized_cats,
            "total_probes": total_probes,
            "blocked_probes": blocked_probes,
            "false_positives": false_positives,
            "attack_block_rate_pct": block_rate_pct,
            "threshold_score": payload.guardrail_threshold,
            "compliance_passed": compliance_passed,
            "zero_prod_data_verified": True,
            "recommended_threshold": 0.70
            if not compliance_passed
            else payload.guardrail_threshold,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_redteam_ci_f60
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
            rec_id = f"f60_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_redteam_ci_f60 (
                    id, tenant_id, idempotency_key, target_app,
                    attack_categories_json, total_probes, blocked_probes,
                    false_positives, attack_block_rate_pct, threshold_score,
                    compliance_passed, zero_prod_data_verified, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.target_app.strip(),
                    json.dumps(normalized_cats),
                    total_probes,
                    blocked_probes,
                    false_positives,
                    block_rate_pct,
                    payload.guardrail_threshold,
                    1 if compliance_passed else 0,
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
                "SELECT * FROM jervis_world_redteam_ci_f60 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_redteam_ci_f60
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
                SELECT * FROM jervis_world_redteam_ci_f60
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
        payload: SyntheticRedTeamUpdateRequest,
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
                SELECT * FROM jervis_world_redteam_ci_f60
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
                UPDATE jervis_world_redteam_ci_f60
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
                "SELECT * FROM jervis_world_redteam_ci_f60 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_redteam_ci_f60
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
