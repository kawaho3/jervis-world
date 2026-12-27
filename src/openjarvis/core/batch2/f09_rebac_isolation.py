"""R38-F09: R22 Authzed ReBAC & Tenant Isolation."""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F09 = "com.kestrel.r38.r22_authzed_rebac_tenant_isolation.v1"
ENTITY_F09 = "jervis_world_reliability_incidents_f09"

RelationType = Literal["owner", "editor", "viewer", "executor"]
PermissionType = Literal["read", "write", "execute", "admin"]
TupleStatusType = Literal["ACTIVE", "REVOKED"]

RELATION_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset({"read", "write", "execute", "admin"}),
    "editor": frozenset({"read", "write"}),
    "executor": frozenset({"read", "execute"}),
    "viewer": frozenset({"read"}),
}

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F09} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    relation TEXT NOT NULL,
    resource TEXT NOT NULL,
    decision TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f09_tenant_updated
    ON {ENTITY_F09} (tenant_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_f09_tenant_subject_resource
    ON {ENTITY_F09} (tenant_id, subject, resource);
"""


class ReBACTupleCreateRequest(BaseModel):
    """Create a ReBAC authorization tuple and evaluate permission."""

    model_config = ConfigDict(extra="forbid")

    subject: str = Field(min_length=1, max_length=128)
    relation: RelationType
    resource: str = Field(min_length=1, max_length=128)
    check_permission: PermissionType = "read"

    @field_validator("subject", "resource")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Value must not be blank.")
        return stripped


class ReBACTupleUpdateRequest(BaseModel):
    """Optimistic-lock update for an existing ReBAC tuple."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    relation: Optional[RelationType] = None
    status: TupleStatusType


def evaluate_rebac_permission(
    relation: str,
    check_permission: str,
    *,
    status: str = "ACTIVE",
) -> Literal["ALLOW", "DENY"]:
    """Evaluate whether a ReBAC relation grants the requested permission."""
    if status != "ACTIVE":
        return "DENY"
    granted = RELATION_PERMISSIONS.get(relation, frozenset())
    return "ALLOW" if check_permission in granted else "DENY"


class ReBACIsolationRepository:
    """Thread-safe SQLite WAL repository for R38-F09 ReBAC tuples."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: ReBACTupleCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        key = idempotency_key.strip()
        if not key:
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            decision = evaluate_rebac_permission(
                payload.relation,
                payload.check_permission,
                status="ACTIVE",
            )
            now = time.time()
            rec_id = f"f09_{uuid.uuid4().hex}"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload.subject}:{payload.relation}:"
                f"{payload.resource}:{decision}:ACTIVE:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F09}
                    (id, tenant_id, idempotency_key, subject, relation,
                     resource, decision, status, version, payload_json,
                     payload_hash, audit_checksum, degraded_fallback_used,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 1, ?, ?, ?, 0, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    key,
                    payload.subject,
                    payload.relation,
                    payload.resource,
                    decision,
                    payload_json,
                    payload_hash,
                    checksum,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ReBACTupleUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            relation = (
                payload.relation
                if payload.relation is not None
                else str(existing["relation"])
            )
            stored_payload = json.loads(str(existing["payload_json"]))
            check_permission = str(stored_payload.get("check_permission", "read"))
            decision = evaluate_rebac_permission(
                relation,
                check_permission,
                status=payload.status,
            )
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{relation}:{payload.status}:"
                f"{decision}:{next_ver}"
            )
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F09}
                SET relation = ?, decision = ?, status = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    relation,
                    decision,
                    payload.status,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F09} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F09} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F09} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
