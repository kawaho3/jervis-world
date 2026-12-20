"""R38-F39: Standalone Desktop Application (Tauri 2 / jarvisd Offline Sync).

Implements SQLite WAL-backed offline delta sync state management, OS platform
validation, monotonic sequence reconciliation across pending ops, and SLA
evaluation (cold launch < 1500ms, idle RAM < 180MB).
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

EVENT_TYPE_F39 = "com.kestrel.r38.standalone_desktop_application.v1"
ALLOWED_OS_PLATFORMS = {"windows", "macos", "linux"}
ALLOWED_STATUSES = {"synced", "pending", "offline", "degraded", "archived"}
MAX_COLD_LAUNCH_MS = 1500.0
MAX_IDLE_RAM_MB = 180.0


def evaluate_desktop_sla(cold_launch_ms: float, idle_ram_mb: float) -> bool:
    """Return True when desktop cold launch < 1500ms and idle RAM < 180MB."""
    return (cold_launch_ms < MAX_COLD_LAUNCH_MS) and (idle_ram_mb < MAX_IDLE_RAM_MB)


def validate_os_platform(os_platform: str) -> str:
    """Validate OS platform against supported desktop targets."""
    normalized = os_platform.strip().lower()
    if normalized not in ALLOWED_OS_PLATFORMS:
        allowed = sorted(ALLOWED_OS_PLATFORMS)
        raise Batch01ValidationError(
            f"Invalid os_platform '{os_platform}'. Allowed: {allowed}."
        )
    return normalized


def reconcile_pending_ops(
    *,
    current_last_seq: int,
    pending_ops: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Deterministically deduplicate, order, and advance monotonic last_seq.

    Each op must contain non-empty ``op_id``, integer ``seq >= 0``, and
    non-empty ``entity``. Duplicate ``op_id`` entries keep the highest ``seq``
    with canonical JSON as a deterministic tie-breaker.
    """
    if isinstance(current_last_seq, bool) or current_last_seq < 0:
        raise Batch01ValidationError("last_seq must be a non-negative integer.")

    deduped: dict[str, dict[str, Any]] = {}
    for idx, raw_op in enumerate(pending_ops):
        if not isinstance(raw_op, dict):
            raise Batch01ValidationError(f"pending_ops[{idx}] must be an object.")
        op_id = raw_op.get("op_id")
        seq = raw_op.get("seq")
        entity = raw_op.get("entity")
        if not isinstance(op_id, str) or not op_id.strip():
            raise Batch01ValidationError(
                f"pending_ops[{idx}].op_id must be a non-empty string."
            )
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise Batch01ValidationError(
                f"pending_ops[{idx}].seq must be a non-negative integer."
            )
        if not isinstance(entity, str) or not entity.strip():
            raise Batch01ValidationError(
                f"pending_ops[{idx}].entity must be a non-empty string."
            )

        clean_op = {
            **raw_op,
            "op_id": op_id.strip(),
            "seq": seq,
            "entity": entity.strip(),
        }
        key = clean_op["op_id"]
        prev = deduped.get(key)
        if prev is None:
            deduped[key] = clean_op
        elif seq > prev["seq"] or (
            seq == prev["seq"] and canonical_json(clean_op) > canonical_json(prev)
        ):
            deduped[key] = clean_op

    ordered = sorted(deduped.values(), key=lambda item: (item["seq"], item["op_id"]))
    new_last_seq = max(
        (item["seq"] for item in ordered),
        default=current_last_seq,
    )
    return ordered, max(current_last_seq, new_last_seq)


class DesktopSyncCreateRequest(BaseModel):
    """Create or replay a standalone desktop sync state record."""

    device_id: str = Field(..., min_length=1, max_length=128)
    os_platform: str = Field(..., min_length=1, max_length=32)
    air_gapped_mode: bool = False
    last_seq: int = Field(default=0, ge=0)
    pending_ops: list[dict[str, Any]] = Field(default_factory=list, max_length=500)
    cold_launch_ms: float = Field(default=620.0, ge=0.0, le=60000.0)
    idle_ram_mb: float = Field(default=95.0, ge=0.0, le=65536.0)
    status: str = Field(default="synced", min_length=2, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)


class DesktopSyncUpdateRequest(BaseModel):
    """Optimistic-lock update for standalone desktop sync state."""

    expected_version: int = Field(..., ge=1)
    os_platform: str | None = Field(default=None, min_length=1, max_length=32)
    air_gapped_mode: bool | None = None
    last_seq: int | None = None
    pending_ops: list[dict[str, Any]] | None = None
    cold_launch_ms: float | None = Field(default=None, ge=0.0, le=60000.0)
    idle_ram_mb: float | None = Field(default=None, ge=0.0, le=65536.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)


class DesktopSyncRepository:
    """SQLite WAL-backed repository for R38-F39 desktop offline sync state."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_desktop_sync_state_f39 (
                    id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    os_platform TEXT NOT NULL,
                    air_gapped_mode INTEGER NOT NULL DEFAULT 0,
                    last_seq INTEGER NOT NULL DEFAULT 0,
                    pending_ops_jsonb TEXT NOT NULL,
                    cold_launch_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    idle_ram_mb DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f39_tenant_updated
                    ON jervis_world_desktop_sync_state_f39 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "device_id": row["device_id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "os_platform": row["os_platform"],
            "air_gapped_mode": bool(row["air_gapped_mode"]),
            "last_seq": row["last_seq"],
            "pending_ops": json.loads(row["pending_ops_jsonb"]),
            "cold_launch_ms": row["cold_launch_ms"],
            "idle_ram_mb": row["idle_ram_mb"],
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
        payload: DesktopSyncCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        os_platform = validate_os_platform(payload.os_platform)
        if payload.status not in ALLOWED_STATUSES:
            allowed = sorted(ALLOWED_STATUSES)
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. Allowed: {allowed}."
            )
        reconciled_ops, reconciled_seq = reconcile_pending_ops(
            current_last_seq=payload.last_seq,
            pending_ops=payload.pending_ops,
        )

        payload_dict = payload.model_dump()
        payload_dict["os_platform"] = os_platform
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_desktop_sync_state_f39 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            sla_met = (
                1
                if evaluate_desktop_sla(payload.cold_launch_ms, payload.idle_ram_mb)
                else 0
            )
            record_id = f"f39_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{reconciled_seq}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_desktop_sync_state_f39 (
                    id, device_id, tenant_id, idempotency_key, os_platform,
                    air_gapped_mode, last_seq, pending_ops_jsonb, cold_launch_ms,
                    idle_ram_mb, sla_met, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    payload.device_id,
                    tenant_id,
                    idempotency_key,
                    os_platform,
                    1 if payload.air_gapped_mode else 0,
                    reconciled_seq,
                    canonical_json(reconciled_ops),
                    payload.cold_launch_ms,
                    payload.idle_ram_mb,
                    sla_met,
                    payload.status,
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
                "SELECT * FROM jervis_world_desktop_sync_state_f39 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_desktop_sync_state_f39 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_desktop_sync_state_f39 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: DesktopSyncUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            allowed = sorted(ALLOWED_STATUSES)
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. Allowed: {allowed}."
            )
        new_os_override = (
            validate_os_platform(payload.os_platform)
            if payload.os_platform is not None
            else None
        )

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_desktop_sync_state_f39 WHERE id = ?",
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

            current_seq = int(row["last_seq"])
            if payload.last_seq is not None:
                if isinstance(payload.last_seq, bool) or payload.last_seq < current_seq:
                    raise Batch01ValidationError(
                        f"Regressing last_seq rejected: {payload.last_seq} "
                        f"< current {current_seq}."
                    )
                target_seq = payload.last_seq
            else:
                target_seq = current_seq

            existing_ops = json.loads(row["pending_ops_jsonb"])
            if payload.pending_ops is not None:
                reconciled_ops, target_seq = reconcile_pending_ops(
                    current_last_seq=target_seq,
                    pending_ops=payload.pending_ops,
                )
            else:
                reconciled_ops = existing_ops

            os_platform = new_os_override or row["os_platform"]
            air_gapped = (
                (1 if payload.air_gapped_mode else 0)
                if payload.air_gapped_mode is not None
                else int(row["air_gapped_mode"])
            )
            cold_launch_ms = (
                payload.cold_launch_ms
                if payload.cold_launch_ms is not None
                else float(row["cold_launch_ms"])
            )
            idle_ram_mb = (
                payload.idle_ram_mb
                if payload.idle_ram_mb is not None
                else float(row["idle_ram_mb"])
            )
            sla_met = 1 if evaluate_desktop_sla(cold_launch_ms, idle_ram_mb) else 0
            status = payload.status if payload.status is not None else row["status"]
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{target_seq}:{status}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_desktop_sync_state_f39 "
                "SET os_platform = ?, air_gapped_mode = ?, last_seq = ?, "
                "pending_ops_jsonb = ?, cold_launch_ms = ?, idle_ram_mb = ?, "
                "sla_met = ?, status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    os_platform,
                    air_gapped,
                    target_seq,
                    canonical_json(reconciled_ops),
                    cold_launch_ms,
                    idle_ram_mb,
                    sla_met,
                    status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_desktop_sync_state_f39 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_desktop_sync_state_f39 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_desktop_sync_state_f39 WHERE id = ?",
                (item_id,),
            )
            return True
