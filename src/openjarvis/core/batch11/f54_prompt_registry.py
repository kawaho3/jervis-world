"""R38-F54: Prompt Registry, Versioning & Rollback."""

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

EVENT_TYPE_F54 = "com.kestrel.r38.prompt_registry_versioning_rollback.v1"
_MULTI_SPACE_RE = re.compile(r"[ \t]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")
_ALLOWED_STATUSES = frozenset({"active", "canary", "rolled_back", "archived"})


class PromptVersionCreateRequest(BaseModel):
    prompt_slug: str = Field(..., min_length=2, max_length=64)
    semver: str = Field(..., min_length=3, max_length=32)
    canary_tag: str = Field(default="stable", min_length=2, max_length=32)
    template_body: str = Field(..., min_length=4, max_length=32000)
    previous_version_id: str | None = Field(default=None, max_length=64)
    compact: bool = True


class PromptVersionUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class PromptRollbackRequest(BaseModel):
    target_version_id: str = Field(..., min_length=4, max_length=64)


def compact_prompt_template(template_body: str) -> tuple[str, float]:
    raw_len = max(1, len(template_body))
    lines = [_MULTI_SPACE_RE.sub(" ", ln).strip() for ln in template_body.splitlines()]
    compacted = _MULTI_NL_RE.sub("\n\n", "\n".join(lines)).strip()
    savings_pct = round(max(0.0, (1.0 - len(compacted) / raw_len) * 100.0), 2)
    return compacted, savings_pct


class PromptRegistryRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_prompt_registry_f54 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    prompt_slug TEXT NOT NULL,
                    semver TEXT NOT NULL,
                    canary_tag TEXT NOT NULL,
                    template_body TEXT NOT NULL,
                    compacted_body TEXT NOT NULL,
                    token_savings_pct DOUBLE PRECISION NOT NULL,
                    previous_version_id TEXT,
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
                CREATE INDEX IF NOT EXISTS idx_f54_tenant_slug
                    ON jervis_world_prompt_registry_f54
                    (tenant_id, prompt_slug, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "prompt_slug": row["prompt_slug"],
            "semver": row["semver"],
            "canary_tag": row["canary_tag"],
            "template_body": row["template_body"],
            "compacted_body": row["compacted_body"],
            "token_savings_pct": row["token_savings_pct"],
            "previous_version_id": row["previous_version_id"],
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
        payload: PromptVersionCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}$", payload.prompt_slug):
            raise Batch01ValidationError(
                "prompt_slug must be lowercase alphanumeric with ._- separators."
            )
        compacted, savings = (
            compact_prompt_template(payload.template_body)
            if payload.compact
            else (payload.template_body, 0.0)
        )
        payload_json = canonical_json(payload.model_dump())
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f54_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.prompt_slug}:"
                f"{payload.semver}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()
            status = "canary" if payload.canary_tag != "stable" else "active"

            conn.execute(
                """
                INSERT INTO jervis_world_prompt_registry_f54 (
                    id, tenant_id, idempotency_key, prompt_slug, semver,
                    canary_tag, template_body, compacted_body, token_savings_pct,
                    previous_version_id, status, version, payload_json,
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
                    payload.prompt_slug,
                    payload.semver,
                    payload.canary_tag,
                    payload.template_body,
                    compacted,
                    savings,
                    payload.previous_version_id,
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
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def rollback(
        self, *, item_id: str, tenant_id: str, target_version_id: str
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            current = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (item_id,),
            ).fetchone()
            target = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (target_version_id,),
            ).fetchone()
            if current is None or target is None:
                return None
            if current["tenant_id"] != tenant_id or target["tenant_id"] != tenant_id:
                raise PermissionError("Cross-tenant rollback denied")
            if current["prompt_slug"] != target["prompt_slug"]:
                raise Batch01ValidationError(
                    "Rollback target must belong to the same prompt_slug."
                )

            now = time.time()
            conn.execute(
                "UPDATE jervis_world_prompt_registry_f54 "
                "SET status = 'rolled_back', version = ?, updated_at = ? WHERE id = ?",
                (int(current["version"]) + 1, now, item_id),
            )
            conn.execute(
                "UPDATE jervis_world_prompt_registry_f54 "
                "SET status = 'active', version = ?, updated_at = ? WHERE id = ?",
                (int(target["version"]) + 1, now, target_version_id),
            )
            restored = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (target_version_id,),
            ).fetchone()
            assert restored is not None
            return self._row_to_dict(restored)

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self, *, item_id: str, tenant_id: str, payload: PromptVersionUpdateRequest
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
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
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_prompt_registry_f54 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_prompt_registry_f54 WHERE id = ?",
                (item_id,),
            )
            return True
