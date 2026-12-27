"""R38-F38: Standalone Web Application — Workspace Session Bootstrap & Prefs.

Manages authenticated workspace sessions, route validation, theme and UI
preferences persistence, and Core Web Vitals LCP SLA tracking (LCP < 1.2s).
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

EVENT_TYPE_F38 = "com.kestrel.r38.standalone_web_application.v1"
MAX_LCP_MS = 1200.0

ACTIVE_ROUTES: list[str] = [
    "/overview",
    "/router/policies",
    "/security/firewall",
    "/grpo",
    "/agents/replay",
    "/settings",
]
ALLOWED_ROUTES: frozenset[str] = frozenset(ACTIVE_ROUTES)
ALLOWED_THEMES: frozenset[str] = frozenset({"system", "light", "dark"})
ALLOWED_STATUSES: frozenset[str] = frozenset({"active", "idle", "closed"})


class WebWorkspaceCreateRequest(BaseModel):
    """Create a standalone web application workspace session."""

    active_route: str = Field(..., min_length=1, max_length=120)
    theme: str = Field(default="system", min_length=1, max_length=32)
    prefs: dict[str, Any] = Field(default_factory=dict)
    lcp_ms: float = Field(default=650.0, ge=0.0, le=60000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class WebWorkspaceUpdateRequest(BaseModel):
    """Optimistic-lock update for an existing workspace session."""

    expected_version: int = Field(..., ge=1)
    active_route: str | None = Field(default=None, max_length=120)
    theme: str | None = Field(default=None, max_length=32)
    prefs: dict[str, Any] | None = None
    lcp_ms: float | None = Field(default=None, ge=0.0, le=60000.0)
    status: str | None = Field(default=None, max_length=32)


def validate_route(active_route: str) -> str:
    """Validate that the requested route is in the allowed workspace routes."""
    cleaned = active_route.strip()
    if cleaned not in ALLOWED_ROUTES:
        raise Batch01ValidationError(
            f"Invalid active_route '{active_route}'. Allowed: {sorted(ALLOWED_ROUTES)}."
        )
    return cleaned


def validate_theme(theme: str) -> str:
    """Validate that the requested theme is one of system, light, or dark."""
    cleaned = theme.strip().lower()
    if cleaned not in ALLOWED_THEMES:
        raise Batch01ValidationError(
            f"Invalid theme '{theme}'. Allowed: {sorted(ALLOWED_THEMES)}."
        )
    return cleaned


def evaluate_lcp_sla(lcp_ms: float) -> bool:
    """Evaluate Core Web Vitals Largest Contentful Paint SLA (LCP < 1.2s)."""
    return float(lcp_ms) < MAX_LCP_MS


class WebWorkspaceRepository:
    """SQLite WAL-backed repository for R38-F38 workspace sessions."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_web_workspace_sessions_f38 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    active_route TEXT NOT NULL,
                    theme TEXT NOT NULL,
                    prefs_jsonb TEXT NOT NULL,
                    lcp_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f38_tenant_updated
                    ON jervis_world_web_workspace_sessions_f38 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "user_id": row["user_id"],
            "idempotency_key": row["idempotency_key"],
            "active_route": row["active_route"],
            "theme": row["theme"],
            "prefs": json.loads(row["prefs_jsonb"]),
            "lcp_ms": row["lcp_ms"],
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
        user_id: str,
        idempotency_key: str,
        payload: WebWorkspaceCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            route = validate_route(payload.active_route)
            theme = validate_theme(payload.theme)
            sla_met = 1 if evaluate_lcp_sla(payload.lcp_ms) else 0
            record_id = f"f38_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{user_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_web_workspace_sessions_f38 (
                    id, tenant_id, user_id, idempotency_key, active_route,
                    theme, prefs_jsonb, lcp_ms, sla_met, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    user_id,
                    idempotency_key,
                    route,
                    theme,
                    canonical_json(payload.prefs),
                    payload.lcp_ms,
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
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_latest_for_user(
        self, tenant_id: str, user_id: str
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 "
                "WHERE tenant_id = ? AND user_id = ? "
                "ORDER BY updated_at DESC LIMIT 1",
                (tenant_id, user_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: WebWorkspaceUpdateRequest,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 WHERE id = ?",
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

            new_route = (
                validate_route(payload.active_route)
                if payload.active_route is not None
                else row["active_route"]
            )
            new_theme = (
                validate_theme(payload.theme)
                if payload.theme is not None
                else row["theme"]
            )
            new_prefs_json = (
                canonical_json(payload.prefs)
                if payload.prefs is not None
                else row["prefs_jsonb"]
            )
            new_lcp_ms = payload.lcp_ms if payload.lcp_ms is not None else row["lcp_ms"]
            new_sla_met = 1 if evaluate_lcp_sla(new_lcp_ms) else 0
            new_status = payload.status if payload.status is not None else row["status"]
            if new_status not in ALLOWED_STATUSES:
                raise Batch01ValidationError(
                    f"Invalid status '{new_status}'. "
                    f"Allowed: {sorted(ALLOWED_STATUSES)}."
                )

            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_route}:{new_status}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_web_workspace_sessions_f38 "
                "SET active_route = ?, theme = ?, prefs_jsonb = ?, lcp_ms = ?, "
                "sla_met = ?, status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_route,
                    new_theme,
                    new_prefs_json,
                    new_lcp_ms,
                    new_sla_met,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_web_workspace_sessions_f38 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_web_workspace_sessions_f38 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_web_workspace_sessions_f38 WHERE id = ?",
                (item_id,),
            )
            return True
