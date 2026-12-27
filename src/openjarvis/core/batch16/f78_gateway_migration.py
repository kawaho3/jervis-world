"""R38-F78: One-Click LiteLLM/Portkey/OpenRouter Migration."""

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

EVENT_TYPE_F78 = "com.kestrel.r38.one_click_litellm_portkey_openrouter_mig.v1"
_ALLOWED_GATEWAYS = frozenset({"litellm", "portkey", "openrouter"})
_ALLOWED_STATUSES = frozenset(
    {"dual_run", "cutover_complete", "shim_generated", "archived"}
)


class GatewayMigrationRequest(BaseModel):
    source_gateway: str = Field(..., min_length=2, max_length=64)
    config_routes: list[str] = Field(..., min_length=1)
    virtual_keys_count: int = Field(..., ge=0)
    custom_hooks: list[str] = Field(default_factory=list)
    dual_run_enabled: bool = True
    cutover_minutes: float = Field(default=5.0, ge=0.1)


class GatewayMigrationUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class GatewayMigrationRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_gateway_migration_f78 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    source_gateway TEXT NOT NULL,
                    virtual_keys_count INTEGER NOT NULL,
                    routes_translated INTEGER NOT NULL,
                    custom_hooks_json TEXT NOT NULL,
                    adapter_shim_generated INTEGER DEFAULT 0,
                    adapter_shim_sha256 TEXT,
                    dual_run_enabled INTEGER DEFAULT 1,
                    openai_sdk_compat INTEGER DEFAULT 1,
                    cutover_minutes DOUBLE PRECISION NOT NULL,
                    cutover_sla_met INTEGER DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f78_tenant_source
                    ON jervis_world_gateway_migration_f78
                    (tenant_id, source_gateway, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "source_gateway": row["source_gateway"],
            "virtual_keys_count": row["virtual_keys_count"],
            "routes_translated": row["routes_translated"],
            "custom_hooks": json.loads(row["custom_hooks_json"]),
            "adapter_shim_generated": bool(row["adapter_shim_generated"]),
            "adapter_shim_sha256": row["adapter_shim_sha256"],
            "dual_run_enabled": bool(row["dual_run_enabled"]),
            "openai_sdk_compat": bool(row["openai_sdk_compat"]),
            "cutover_minutes": row["cutover_minutes"],
            "cutover_sla_met": bool(row["cutover_sla_met"]),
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
        payload: GatewayMigrationRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        source_gateway = payload.source_gateway.strip().lower()
        if source_gateway not in _ALLOWED_GATEWAYS:
            raise Batch01ValidationError(
                f"Invalid source_gateway '{payload.source_gateway}'. "
                f"Allowed: {sorted(_ALLOWED_GATEWAYS)}."
            )

        routes_translated = len(payload.config_routes)
        openai_sdk_compat = True
        cutover_sla_met = payload.cutover_minutes < 10.0
        clean_hooks = [hook.strip() for hook in payload.custom_hooks if hook.strip()]
        custom_hooks_json = canonical_json(clean_hooks)

        if clean_hooks:
            adapter_shim_generated = True
            adapter_shim_sha256: str | None = hashlib.sha256(
                custom_hooks_json.encode("utf-8")
            ).hexdigest()
            status = "shim_generated"
        else:
            adapter_shim_generated = False
            adapter_shim_sha256 = None
            status = "dual_run" if payload.dual_run_enabled else "cutover_complete"

        safe_payload = {
            "source_gateway": source_gateway,
            "config_routes": [r.strip() for r in payload.config_routes],
            "routes_translated": routes_translated,
            "virtual_keys_count": payload.virtual_keys_count,
            "custom_hooks": clean_hooks,
            "adapter_shim_generated": adapter_shim_generated,
            "adapter_shim_sha256": adapter_shim_sha256,
            "dual_run_enabled": payload.dual_run_enabled,
            "openai_sdk_compat": openai_sdk_compat,
            "cutover_minutes": payload.cutover_minutes,
            "cutover_sla_met": cutover_sla_met,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_gateway_migration_f78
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
            rec_id = f"f78_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_gateway_migration_f78 (
                    id, tenant_id, idempotency_key, source_gateway,
                    virtual_keys_count, routes_translated, custom_hooks_json,
                    adapter_shim_generated, adapter_shim_sha256,
                    dual_run_enabled, openai_sdk_compat, cutover_minutes,
                    cutover_sla_met, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    source_gateway,
                    payload.virtual_keys_count,
                    routes_translated,
                    custom_hooks_json,
                    1 if adapter_shim_generated else 0,
                    adapter_shim_sha256,
                    1 if payload.dual_run_enabled else 0,
                    1 if openai_sdk_compat else 0,
                    payload.cutover_minutes,
                    1 if cutover_sla_met else 0,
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
                "SELECT * FROM jervis_world_gateway_migration_f78 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_gateway_migration_f78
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
                SELECT * FROM jervis_world_gateway_migration_f78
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
        payload: GatewayMigrationUpdateRequest,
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
                SELECT * FROM jervis_world_gateway_migration_f78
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
                UPDATE jervis_world_gateway_migration_f78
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
                "SELECT * FROM jervis_world_gateway_migration_f78 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_gateway_migration_f78
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
