"""R38-F32: Sandboxed Plugin & Marketplace Hook Runtime.

Implements capability-manifest sandboxing (rejecting privileged host/fs/shell
escalations), HMAC-SHA256 manifest signing and constant-time verification via
the validated platform signing secret, and < 20ms hook cold-start SLA tracking.
"""

from __future__ import annotations

import hashlib
import hmac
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

EVENT_TYPE_F32 = "com.kestrel.r38.sandboxed_plugin_marketplace_hook_runtime.v1"
ALLOWED_CAPABILITIES = frozenset(
    {
        "read:context",
        "write:annotations",
        "emit:cloudevent",
        "kv:scoped",
        "http:allowlisted",
    }
)
ALLOWED_HOOKS = frozenset(
    {
        "pre_ingest",
        "post_ingest",
        "pre_tool_call",
        "post_response",
        "on_schedule",
    }
)
MAX_COLD_START_MS = 20.0


class PluginInstallRequest(BaseModel):
    """Install a capability-sandboxed marketplace plugin."""

    plugin_slug: str = Field(..., min_length=3, max_length=100)
    plugin_version: str = Field(..., min_length=3, max_length=32)
    hook_points: list[str] = Field(..., min_length=1, max_length=10)
    capabilities: list[str] = Field(..., min_length=1, max_length=10)
    cold_start_ms: float = Field(default=6.5, ge=0.0, le=5000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PluginUpdateRequest(BaseModel):
    """Optimistic-lock update for plugin status or capabilities."""

    expected_version: int = Field(..., ge=1)
    capabilities: list[str] | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def sign_plugin_manifest(
    *,
    signing_secret: str,
    tenant_id: str,
    plugin_slug: str,
    plugin_version: str,
    capabilities: list[str],
) -> str:
    """Sign a capability manifest with HMAC-SHA256."""
    body = canonical_json(
        {
            "tenant_id": tenant_id,
            "plugin_slug": plugin_slug,
            "plugin_version": plugin_version,
            "capabilities": sorted(set(capabilities)),
        }
    )
    return hmac.new(
        signing_secret.encode("utf-8"),
        body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_plugin_manifest(
    *,
    signing_secret: str,
    tenant_id: str,
    plugin_slug: str,
    plugin_version: str,
    capabilities: list[str],
    signature: str,
) -> bool:
    """Verify a plugin manifest signature in constant time."""
    expected = sign_plugin_manifest(
        signing_secret=signing_secret,
        tenant_id=tenant_id,
        plugin_slug=plugin_slug,
        plugin_version=plugin_version,
        capabilities=capabilities,
    )
    return hmac.compare_digest(expected, signature)


class PluginRuntimeRepository:
    """SQLite WAL-backed repository for R38-F32 sandboxed plugin runtime."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_installed_extensions_f32 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    plugin_slug TEXT NOT NULL,
                    plugin_version TEXT NOT NULL,
                    hook_points_json TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    manifest_signature TEXT NOT NULL,
                    cold_start_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f32_tenant_updated
                    ON jervis_world_installed_extensions_f32 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _validate_manifest(hooks: list[str], capabilities: list[str]) -> None:
        bad_hooks = sorted(set(hooks) - ALLOWED_HOOKS)
        if bad_hooks:
            raise Batch01ValidationError(
                f"Disallowed hook points: {bad_hooks}. "
                f"Allowed: {sorted(ALLOWED_HOOKS)}."
            )
        bad_caps = sorted(set(capabilities) - ALLOWED_CAPABILITIES)
        if bad_caps:
            raise Batch01ValidationError(
                f"Disallowed sandbox capabilities: {bad_caps}. "
                f"Allowed: {sorted(ALLOWED_CAPABILITIES)}."
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "plugin_slug": row["plugin_slug"],
            "plugin_version": row["plugin_version"],
            "hook_points": json.loads(row["hook_points_json"]),
            "capabilities": json.loads(row["capabilities_json"]),
            "manifest_signature": row["manifest_signature"],
            "cold_start_ms": row["cold_start_ms"],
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
        payload: PluginInstallRequest,
        signing_secret: str,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        self._validate_manifest(payload.hook_points, payload.capabilities)

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            sorted_caps = sorted(set(payload.capabilities))
            sorted_hooks = sorted(set(payload.hook_points))
            sig = sign_plugin_manifest(
                signing_secret=signing_secret,
                tenant_id=tenant_id,
                plugin_slug=payload.plugin_slug,
                plugin_version=payload.plugin_version,
                capabilities=sorted_caps,
            )
            sla_met = 1 if payload.cold_start_ms < MAX_COLD_START_MS else 0
            record_id = f"f32_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{sig}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_installed_extensions_f32 (
                    id, tenant_id, idempotency_key, plugin_slug, plugin_version,
                    hook_points_json, capabilities_json, manifest_signature,
                    cold_start_ms, sla_met, status, version, payload_json,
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
                    payload.plugin_slug,
                    payload.plugin_version,
                    canonical_json(sorted_hooks),
                    canonical_json(sorted_caps),
                    sig,
                    payload.cold_start_ms,
                    sla_met,
                    "active",
                    1,
                    canonical_json({"metadata": payload.metadata}),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: PluginUpdateRequest,
        signing_secret: str,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"active", "paused", "quarantined", "uninstalled"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 WHERE id = ?",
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

            caps = (
                sorted(set(payload.capabilities))
                if payload.capabilities is not None
                else json.loads(row["capabilities_json"])
            )
            self._validate_manifest(json.loads(row["hook_points_json"]), caps)
            sig = sign_plugin_manifest(
                signing_secret=signing_secret,
                tenant_id=tenant_id,
                plugin_slug=row["plugin_slug"],
                plugin_version=row["plugin_version"],
                capabilities=caps,
            )
            new_status = payload.status or row["status"]
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{sig}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_installed_extensions_f32 "
                "SET capabilities_json = ?, manifest_signature = ?, status = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    canonical_json(caps),
                    sig,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_installed_extensions_f32 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_installed_extensions_f32 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_installed_extensions_f32 WHERE id = ?",
                (item_id,),
            )
            return True
