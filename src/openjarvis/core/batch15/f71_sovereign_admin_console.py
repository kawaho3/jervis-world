"""R38-F71: Sovereign Gateway Admin Web Console."""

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

EVENT_TYPE_F71 = "com.kestrel.r38.sovereign_gateway_admin_web_console.v1"
LOAD_SLA_MS = 100.0
CLICKHOUSE_OFFLOAD_THRESHOLD = 100_000

ALLOWED_PANELS = frozenset({"keys", "finops", "dlp", "evals", "loras"})
DEFAULT_PANELS = ["keys", "finops", "dlp", "evals", "loras"]
ALLOWED_STATUSES = frozenset({"active", "clickhouse_offloaded", "archived"})


class AdminConsoleConfigRequest(BaseModel):
    workspace_slug: str = Field(..., min_length=1, max_length=64)
    active_panels: list[str] = Field(default_factory=lambda: list(DEFAULT_PANELS))
    oidc_rbac_enforced: bool = True
    dashboard_load_ms: float = Field(default=42.0, ge=0.0, le=10000.0)
    log_row_count: int = Field(default=5000, ge=0)
    policy_prompt: str = Field(default="enforce-zero-trust")


class AdminConsoleUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SovereignAdminConsoleRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_admin_console_f71 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    workspace_slug TEXT NOT NULL,
                    active_panels_json TEXT NOT NULL,
                    oidc_rbac_enforced INTEGER NOT NULL DEFAULT 1,
                    dashboard_load_ms DOUBLE PRECISION NOT NULL,
                    load_sla_met INTEGER NOT NULL DEFAULT 1,
                    log_row_count INTEGER NOT NULL DEFAULT 0,
                    clickhouse_offload_used INTEGER NOT NULL DEFAULT 0,
                    copilot_policy_digest TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f71_tenant_ws
                    ON jervis_world_admin_console_f71
                    (tenant_id, workspace_slug, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "workspace_slug": row["workspace_slug"],
            "active_panels": json.loads(row["active_panels_json"]),
            "oidc_rbac_enforced": bool(row["oidc_rbac_enforced"]),
            "dashboard_load_ms": float(row["dashboard_load_ms"]),
            "load_sla_met": bool(row["load_sla_met"]),
            "log_row_count": int(row["log_row_count"]),
            "clickhouse_offload_used": bool(row["clickhouse_offload_used"]),
            "copilot_policy_digest": row["copilot_policy_digest"],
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
        payload: AdminConsoleConfigRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        if not payload.oidc_rbac_enforced:
            raise Batch01ValidationError("OIDC+R22 RBAC must be enforced")

        workspace_slug = payload.workspace_slug.strip()
        if not workspace_slug:
            raise Batch01ValidationError("workspace_slug must not be empty.")

        panels = [p.strip() for p in payload.active_panels]
        invalid_panels = sorted(set(panels) - ALLOWED_PANELS)
        if invalid_panels:
            raise Batch01ValidationError(
                f"Invalid active_panels: {invalid_panels}. "
                f"Allowed: {sorted(ALLOWED_PANELS)}."
            )

        dashboard_load_ms = float(payload.dashboard_load_ms)
        log_row_count = int(payload.log_row_count)
        policy_prompt = payload.policy_prompt

        load_sla_met = dashboard_load_ms < LOAD_SLA_MS
        clickhouse_offload_used = log_row_count > CLICKHOUSE_OFFLOAD_THRESHOLD
        status = "clickhouse_offloaded" if clickhouse_offload_used else "active"
        copilot_policy_digest = hashlib.sha256(
            policy_prompt.encode("utf-8")
        ).hexdigest()
        active_panels_json = json.dumps(panels, separators=(",", ":"))

        safe_payload = {
            "workspace_slug": workspace_slug,
            "active_panels": panels,
            "oidc_rbac_enforced": True,
            "dashboard_load_ms": dashboard_load_ms,
            "load_sla_met": load_sla_met,
            "log_row_count": log_row_count,
            "clickhouse_offload_used": clickhouse_offload_used,
            "copilot_policy_digest": copilot_policy_digest,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_admin_console_f71 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f71_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{workspace_slug}:{log_row_count}:"
                f"{dashboard_load_ms}:{copilot_policy_digest}:{status}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_admin_console_f71 (
                    id, tenant_id, idempotency_key, workspace_slug,
                    active_panels_json, oidc_rbac_enforced, dashboard_load_ms,
                    load_sla_met, log_row_count, clickhouse_offload_used,
                    copilot_policy_digest, status, version, payload_json,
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
                    workspace_slug,
                    active_panels_json,
                    1,
                    dashboard_load_ms,
                    1 if load_sla_met else 0,
                    log_row_count,
                    1 if clickhouse_offload_used else 0,
                    copilot_policy_digest,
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
                "SELECT * FROM jervis_world_admin_console_f71 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_admin_console_f71 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_admin_console_f71 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: AdminConsoleUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_admin_console_f71 "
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
                "UPDATE jervis_world_admin_console_f71 "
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
                "SELECT * FROM jervis_world_admin_console_f71 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_admin_console_f71 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
