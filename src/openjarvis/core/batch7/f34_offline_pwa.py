"""R38-F34: Offline-First Responsive PWA & Push Alerts.

Implements deterministic offline sync-cursor reconciliation, deduplicated and
sequence-ordered pending mutation queues, storage backend validation
(indexeddb|opfs), SHA-256 push subscription hashing (never persisting raw push
endpoint URLs), and Lighthouse PWA >= 95 SLA tracking backed by SQLite WAL.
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

EVENT_TYPE_F34 = "com.kestrel.r38.offline_first_responsive_pwa_push_alerts.v1"
MIN_LIGHTHOUSE_PWA_SCORE = 95
VALID_STORAGE_BACKENDS = frozenset({"indexeddb", "opfs"})
ALLOWED_STATUSES = frozenset({"synced", "pending", "degraded", "archived"})
_MUTATION_KEYS = ("mutation_id", "op", "seq")


class MobileSyncCreateRequest(BaseModel):
    """Create request to register a PWA sync cursor and push alert binding."""

    device_id: str = Field(..., min_length=1, max_length=128)
    storage_backend: str = Field(..., min_length=1, max_length=32)
    initial_cursor: int = Field(default=0)
    pending_mutations: list[dict[str, Any]] = Field(default_factory=list)
    push_endpoint: str = Field(..., min_length=1, max_length=2048)
    lighthouse_pwa_score: int = Field(default=100)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MobileSyncUpdateRequest(BaseModel):
    """Optimistic-lock update for a mobile sync cursor record."""

    expected_version: int = Field(..., ge=1)
    storage_backend: str | None = Field(default=None, min_length=1, max_length=32)
    sync_cursor: int | None = None
    pending_mutations: list[dict[str, Any]] | None = None
    push_endpoint: str | None = Field(default=None, min_length=1, max_length=2048)
    lighthouse_pwa_score: int | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def validate_storage_backend(storage_backend: str) -> str:
    """Validate storage backend is one of {'indexeddb', 'opfs'}."""
    normalized = storage_backend.strip().lower()
    if normalized not in VALID_STORAGE_BACKENDS:
        allowed = sorted(VALID_STORAGE_BACKENDS)
        raise Batch01ValidationError(
            f"Invalid storage_backend '{storage_backend}'. Allowed: {allowed}."
        )
    return normalized


def hash_push_endpoint(push_endpoint: str) -> str:
    """Validate HTTPS push subscription endpoint and return its SHA-256 hex."""
    cleaned = push_endpoint.strip()
    if not cleaned.startswith("https://") or len(cleaned) <= len("https://"):
        raise Batch01ValidationError(
            "push_endpoint must be a valid URL starting with 'https://'."
        )
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def validate_lighthouse_score(score: int) -> int:
    """Validate Lighthouse PWA score is an integer in 0..100."""
    if isinstance(score, bool) or not isinstance(score, int):
        raise Batch01ValidationError("lighthouse_pwa_score must be an integer.")
    if score < 0 or score > 100:
        raise Batch01ValidationError(
            f"lighthouse_pwa_score={score} out of range 0..100."
        )
    return score


def reconcile_mutations_and_cursor(
    *,
    initial_cursor: int,
    pending_mutations: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate, order mutations by seq, and advance sync_cursor monotonically."""
    if isinstance(initial_cursor, bool) or not isinstance(initial_cursor, int):
        raise Batch01ValidationError("sync_cursor must be an integer.")
    if initial_cursor < 0:
        raise Batch01ValidationError("sync_cursor must be non-negative.")

    dedup: dict[str, dict[str, Any]] = {}
    for idx, mut in enumerate(pending_mutations):
        if not isinstance(mut, dict):
            raise Batch01ValidationError(f"pending_mutations[{idx}] must be an object.")
        for key in _MUTATION_KEYS:
            if key not in mut:
                raise Batch01ValidationError(
                    f"pending_mutations[{idx}] missing required field '{key}'."
                )
        mutation_id = mut["mutation_id"]
        op = mut["op"]
        seq = mut["seq"]
        if not isinstance(mutation_id, str) or not mutation_id.strip():
            raise Batch01ValidationError(
                f"pending_mutations[{idx}].mutation_id must be a non-empty string."
            )
        if not isinstance(op, str) or not op.strip():
            raise Batch01ValidationError(
                f"pending_mutations[{idx}].op must be a non-empty string."
            )
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise Batch01ValidationError(
                f"pending_mutations[{idx}].seq must be a non-negative integer."
            )
        mid = mutation_id.strip()
        entry = {"mutation_id": mid, "op": op.strip(), "seq": seq}
        prev = dedup.get(mid)
        if prev is None or seq >= prev["seq"]:
            dedup[mid] = entry

    ordered = sorted(dedup.values(), key=lambda m: (m["seq"], m["mutation_id"]))
    max_seq = max((m["seq"] for m in ordered), default=initial_cursor)
    return ordered, max(initial_cursor, max_seq)


def _sanitize_payload(
    payload_dict: dict[str, Any], push_endpoint_sha256: str
) -> dict[str, Any]:
    sanitized = {k: v for k, v in payload_dict.items() if k != "push_endpoint"}
    sanitized["push_endpoint_sha256"] = push_endpoint_sha256
    return sanitized


class MobileSyncCursorRepository:
    """SQLite WAL-backed repository for R38-F34 mobile sync cursors."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_mobile_sync_cursors_f34 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    storage_backend TEXT NOT NULL,
                    sync_cursor INTEGER NOT NULL DEFAULT 0,
                    pending_mutations_json TEXT NOT NULL,
                    push_endpoint_sha256 TEXT NOT NULL,
                    lighthouse_pwa_score INTEGER NOT NULL DEFAULT 100,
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
                CREATE INDEX IF NOT EXISTS idx_f34_tenant_updated
                    ON jervis_world_mobile_sync_cursors_f34
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "device_id": row["device_id"],
            "storage_backend": row["storage_backend"],
            "sync_cursor": row["sync_cursor"],
            "pending_mutations": json.loads(row["pending_mutations_json"]),
            "push_endpoint_sha256": row["push_endpoint_sha256"],
            "lighthouse_pwa_score": row["lighthouse_pwa_score"],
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
        payload: MobileSyncCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        raw_canonical = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(raw_canonical.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            backend = validate_storage_backend(payload.storage_backend)
            push_sha256 = hash_push_endpoint(payload.push_endpoint)
            pwa_score = validate_lighthouse_score(payload.lighthouse_pwa_score)
            ordered_muts, cursor = reconcile_mutations_and_cursor(
                initial_cursor=payload.initial_cursor,
                pending_mutations=payload.pending_mutations,
            )
            sla_met = 1 if pwa_score >= MIN_LIGHTHOUSE_PWA_SCORE else 0
            muts_json = canonical_json(ordered_muts)
            sanitized_json = canonical_json(
                _sanitize_payload(payload_dict, push_sha256)
            )

            record_id = f"f34_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.device_id}:{backend}:"
                f"{cursor}:{push_sha256}:{pwa_score}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            status = "degraded" if degraded else "synced"
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_mobile_sync_cursors_f34 (
                    id, tenant_id, idempotency_key, device_id,
                    storage_backend, sync_cursor, pending_mutations_json,
                    push_endpoint_sha256, lighthouse_pwa_score, sla_met,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.device_id,
                    backend,
                    cursor,
                    muts_json,
                    push_sha256,
                    pwa_score,
                    sla_met,
                    status,
                    1,
                    sanitized_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: MobileSyncUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 WHERE id = ?",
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

            current_cursor = int(row["sync_cursor"])
            if payload.sync_cursor is not None:
                if (
                    isinstance(payload.sync_cursor, bool)
                    or not isinstance(payload.sync_cursor, int)
                    or payload.sync_cursor < 0
                ):
                    raise Batch01ValidationError(
                        "sync_cursor must be a non-negative integer."
                    )
                if payload.sync_cursor < current_cursor:
                    raise Batch01ValidationError(
                        f"sync_cursor regression rejected: "
                        f"{payload.sync_cursor} < {current_cursor}."
                    )
                base_cursor = payload.sync_cursor
            else:
                base_cursor = current_cursor

            new_backend = (
                validate_storage_backend(payload.storage_backend)
                if payload.storage_backend is not None
                else str(row["storage_backend"])
            )
            new_push_sha256 = (
                hash_push_endpoint(payload.push_endpoint)
                if payload.push_endpoint is not None
                else str(row["push_endpoint_sha256"])
            )
            new_pwa_score = (
                validate_lighthouse_score(payload.lighthouse_pwa_score)
                if payload.lighthouse_pwa_score is not None
                else int(row["lighthouse_pwa_score"])
            )
            existing_muts = json.loads(row["pending_mutations_json"])
            muts_input = (
                payload.pending_mutations
                if payload.pending_mutations is not None
                else existing_muts
            )
            ordered_muts, new_cursor = reconcile_mutations_and_cursor(
                initial_cursor=base_cursor,
                pending_mutations=muts_input,
            )
            new_muts_json = canonical_json(ordered_muts)
            new_sla_met = 1 if new_pwa_score >= MIN_LIGHTHOUSE_PWA_SCORE else 0
            new_status = payload.status or str(row["status"])
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_backend}:"
                f"{new_cursor}:{new_push_sha256}:{new_pwa_score}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_mobile_sync_cursors_f34 "
                "SET storage_backend = ?, sync_cursor = ?, "
                "pending_mutations_json = ?, push_endpoint_sha256 = ?, "
                "lighthouse_pwa_score = ?, sla_met = ?, status = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    new_backend,
                    new_cursor,
                    new_muts_json,
                    new_push_sha256,
                    new_pwa_score,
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
                "SELECT * FROM jervis_world_mobile_sync_cursors_f34 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_mobile_sync_cursors_f34 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_mobile_sync_cursors_f34 WHERE id = ?",
                (item_id,),
            )
            return True
