"""R38-F76: Shadow-AI Discovery & Egress Proxy."""

from __future__ import annotations

import hashlib
import json
import re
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

EVENT_TYPE_F76 = "com.kestrel.r38.shadow_ai_discovery_egress_proxy.v1"
_ALLOWED_TLS_MODES = frozenset({"inspect", "approved_bypass"})
_ALLOWED_STATUSES = frozenset({"logged", "blocked", "bypassed", "archived"})
_DLP_BLOCK_THRESHOLD = 70.0

_DLP_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "api_key",
        re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{8,}\b|\bAKIA[0-9A-Z]{16}\b|"
            r"api[_-]?key\s*[:=]|bearer\s+[A-Za-z0-9._-]{12,})",
            re.IGNORECASE,
        ),
        45.0,
    ),
    (
        "private_secret",
        re.compile(
            r"(?:BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|password\s*[:=]|"
            r"client[_-]?secret\s*[:=])",
            re.IGNORECASE,
        ),
        40.0,
    ),
    (
        "ssn_pii",
        re.compile(
            r"(?:\b\d{3}-\d{2}-\d{4}\b|\bssn\b|social\s+security|"
            r"credit\s+card|passport\s*(?:no|number|#))",
            re.IGNORECASE,
        ),
        45.0,
    ),
    (
        "proprietary_ip",
        re.compile(
            r"(?:trade\s+secret|proprietary|confidential|internal\s+only|"
            r"do\s+not\s+distribute)",
            re.IGNORECASE,
        ),
        30.0,
    ),
    (
        "source_code",
        re.compile(
            r"(?:source\s+code|\bdef\s+\w+\s*\(|\bclass\s+\w+\s*[:\(]|"
            r"\bSELECT\s+.+\s+FROM\b)",
            re.IGNORECASE,
        ),
        25.0,
    ),
)


def classify_dlp_risk(payload_sample: str | None) -> tuple[float, list[str]]:
    """Score DLP risk in [0.0, 100.0] from a payload sample."""
    if not payload_sample:
        return 0.0, []
    score = 0.0
    matched: list[str] = []
    for name, pattern, weight in _DLP_RULES:
        if pattern.search(payload_sample):
            score += weight
            matched.append(name)
    return round(min(100.0, score), 2), matched


class ShadowAiProxyRequest(BaseModel):
    target_domain: str = Field(..., min_length=3, max_length=253)
    sni_hostname: str = Field(..., min_length=3, max_length=253)
    tls_inspect_mode: str = Field(default="inspect", min_length=2, max_length=32)
    approved_bypass_ticket: str | None = Field(default=None, max_length=128)
    payload_sample: str | None = Field(default=None, max_length=8192)
    intent_category: str = Field(default="general_query", min_length=2, max_length=64)


class ShadowAiProxyUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ShadowAiEgressProxyRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_shadow_ai_proxy_f76 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    target_domain TEXT NOT NULL,
                    sni_hostname TEXT NOT NULL,
                    tls_inspect_mode TEXT NOT NULL,
                    approved_bypass INTEGER NOT NULL DEFAULT 0,
                    dlp_risk_score DOUBLE PRECISION NOT NULL,
                    intent_category TEXT NOT NULL,
                    saas_ai_logged INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f76_tenant_domain
                    ON jervis_world_shadow_ai_proxy_f76
                    (tenant_id, target_domain, updated_at)
                """
            )

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "target_domain": row["target_domain"],
            "sni_hostname": row["sni_hostname"],
            "tls_inspect_mode": row["tls_inspect_mode"],
            "approved_bypass": bool(row["approved_bypass"]),
            "dlp_risk_score": row["dlp_risk_score"],
            "intent_category": row["intent_category"],
            "saas_ai_logged": bool(row["saas_ai_logged"]),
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
        payload: ShadowAiProxyRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        mode = payload.tls_inspect_mode.strip().lower()
        if mode not in _ALLOWED_TLS_MODES:
            raise Batch01ValidationError(
                f"Invalid tls_inspect_mode '{payload.tls_inspect_mode}'. "
                f"Allowed: {sorted(_ALLOWED_TLS_MODES)}."
            )

        ticket = (payload.approved_bypass_ticket or "").strip()
        approved_bypass = mode == "approved_bypass"
        if approved_bypass and not ticket:
            raise Batch01ValidationError(
                "approved_bypass_ticket is required when "
                "tls_inspect_mode is 'approved_bypass'."
            )

        target_domain = payload.target_domain.strip().lower()
        sni_hostname = payload.sni_hostname.strip().lower()
        intent_category = payload.intent_category.strip().lower()
        dlp_risk_score, matched_rules = classify_dlp_risk(payload.payload_sample)
        saas_ai_logged = True

        if dlp_risk_score >= _DLP_BLOCK_THRESHOLD and not approved_bypass:
            status = "blocked"
        elif approved_bypass:
            status = "bypassed"
        else:
            status = "logged"

        sample_digest = (
            hashlib.sha256(payload.payload_sample.encode("utf-8")).hexdigest()
            if payload.payload_sample
            else None
        )
        safe_payload = {
            "target_domain": target_domain,
            "sni_hostname": sni_hostname,
            "tls_inspect_mode": mode,
            "approved_bypass": approved_bypass,
            "approved_bypass_ticket": ticket or None,
            "dlp_risk_score": dlp_risk_score,
            "matched_dlp_rules": matched_rules,
            "intent_category": intent_category,
            "saas_ai_logged": saas_ai_logged,
            "sample_sha256": sample_digest,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_shadow_ai_proxy_f76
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
            rec_id = f"f76_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_shadow_ai_proxy_f76 (
                    id, tenant_id, idempotency_key, target_domain,
                    sni_hostname, tls_inspect_mode, approved_bypass,
                    dlp_risk_score, intent_category, saas_ai_logged,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    target_domain,
                    sni_hostname,
                    mode,
                    1 if approved_bypass else 0,
                    dlp_risk_score,
                    intent_category,
                    1 if saas_ai_logged else 0,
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
                "SELECT * FROM jervis_world_shadow_ai_proxy_f76 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_shadow_ai_proxy_f76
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
                SELECT * FROM jervis_world_shadow_ai_proxy_f76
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
        payload: ShadowAiProxyUpdateRequest,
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
                SELECT * FROM jervis_world_shadow_ai_proxy_f76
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
                f"{record_id}:{tenant_id}:{row['payload_hash']}:"
                f"{new_status}:{next_version}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                """
                UPDATE jervis_world_shadow_ai_proxy_f76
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
                "SELECT * FROM jervis_world_shadow_ai_proxy_f76 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_shadow_ai_proxy_f76
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
