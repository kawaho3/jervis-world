"""R38-F70: Custom Provider Plugin & Private VPC SDK."""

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

EVENT_TYPE_F70 = "com.kestrel.r38.custom_provider_plugin_private_vpc_sdk.v1"
_ALLOWED_ADAPTERS = frozenset({"tgi", "trt_llm", "bedrock_vpc", "custom_openai"})
_ALLOWED_STATUSES = frozenset({"active", "drift_detected", "archived"})


class VpcProviderPluginRequest(BaseModel):
    plugin_name: str = Field(..., min_length=2, max_length=128)
    adapter_type: str = Field(..., min_length=2, max_length=32)
    vpc_endpoint_url: str = Field(..., min_length=8, max_length=256)
    mtls_enabled: bool = True
    allow_public_egress: bool = False
    onboard_minutes: float = Field(default=6.5, ge=0.1, le=240.0)
    schema_drift_detected: bool = False


class VpcProviderPluginUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class VpcProviderPluginRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_vpc_provider_plugin_f70 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    plugin_name TEXT NOT NULL,
                    adapter_type TEXT NOT NULL,
                    vpc_endpoint_url TEXT NOT NULL,
                    mtls_enabled INTEGER NOT NULL DEFAULT 1,
                    vpc_only_egress INTEGER NOT NULL DEFAULT 1,
                    onboard_minutes DOUBLE PRECISION NOT NULL,
                    onboard_sla_met INTEGER NOT NULL DEFAULT 1,
                    schema_drift_detected INTEGER NOT NULL DEFAULT 0,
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
                CREATE INDEX IF NOT EXISTS idx_f70_tenant_plugin
                    ON jervis_world_vpc_provider_plugin_f70
                    (tenant_id, plugin_name, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "plugin_name": row["plugin_name"],
            "adapter_type": row["adapter_type"],
            "vpc_endpoint_url": row["vpc_endpoint_url"],
            "mtls_enabled": bool(row["mtls_enabled"]),
            "vpc_only_egress": bool(row["vpc_only_egress"]),
            "onboard_minutes": row["onboard_minutes"],
            "onboard_sla_met": bool(row["onboard_sla_met"]),
            "schema_drift_detected": bool(row["schema_drift_detected"]),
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
        payload: VpcProviderPluginRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        adapter = payload.adapter_type.strip().lower()
        if adapter not in _ALLOWED_ADAPTERS:
            raise Batch01ValidationError(
                f"Unsupported adapter_type '{payload.adapter_type}'. "
                f"Allowed: {sorted(_ALLOWED_ADAPTERS)}."
            )
        if not payload.mtls_enabled or payload.allow_public_egress:
            raise Batch01ValidationError(
                "mTLS VPC-only egress policy violated: mtls_enabled must be True "
                "and allow_public_egress must be False."
            )
        url = payload.vpc_endpoint_url.strip()
        if not url.startswith(("https://", "grpcs://")):
            raise Batch01ValidationError(
                "vpc_endpoint_url must use https:// or grpcs://."
            )

        onboard_sla_met = payload.onboard_minutes < 15.0
        status = "drift_detected" if payload.schema_drift_detected else "active"

        safe_payload = {
            "plugin_name": payload.plugin_name.strip(),
            "adapter_type": adapter,
            "vpc_endpoint_url": url,
            "mtls_enabled": True,
            "vpc_only_egress": True,
            "onboard_minutes": payload.onboard_minutes,
            "onboard_sla_met": onboard_sla_met,
            "schema_drift_detected": payload.schema_drift_detected,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_vpc_provider_plugin_f70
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
            rec_id = f"f70_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_vpc_provider_plugin_f70 (
                    id, tenant_id, idempotency_key, plugin_name, adapter_type,
                    vpc_endpoint_url, mtls_enabled, vpc_only_egress,
                    onboard_minutes, onboard_sla_met, schema_drift_detected,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.plugin_name.strip(),
                    adapter,
                    url,
                    payload.onboard_minutes,
                    1 if onboard_sla_met else 0,
                    1 if payload.schema_drift_detected else 0,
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
                "SELECT * FROM jervis_world_vpc_provider_plugin_f70 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_vpc_provider_plugin_f70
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
                SELECT * FROM jervis_world_vpc_provider_plugin_f70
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
        payload: VpcProviderPluginUpdateRequest,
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
                SELECT * FROM jervis_world_vpc_provider_plugin_f70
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
                UPDATE jervis_world_vpc_provider_plugin_f70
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
                "SELECT * FROM jervis_world_vpc_provider_plugin_f70 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_vpc_provider_plugin_f70
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
