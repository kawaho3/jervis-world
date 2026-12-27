"""R38-F77: Multi-Region Active-Active Control Sync."""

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

EVENT_TYPE_F77 = "com.kestrel.r38.multi_region_active_active_control_sync.v1"
_ALLOWED_STATUSES = frozenset({"synced", "crdt_reconciled", "degraded", "archived"})
_POP_HOP_SLA_MS = 15.0


class MultiRegionSyncRequest(BaseModel):
    primary_region: str = Field(..., min_length=2, max_length=64)
    replica_regions: list[str] = Field(default_factory=list)
    gdpr_eu_pinned: bool = True
    local_pop_hop_ms: float = Field(..., ge=0.1)
    split_brain_detected: bool = False
    crdt_key_updates: dict[str, str] = Field(default_factory=dict)


class MultiRegionSyncUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def _compute_crdt_digest(
    primary_region: str,
    replica_regions: list[str],
    crdt_key_updates: dict[str, str],
) -> str:
    sorted_replicas = sorted(replica_regions)
    sorted_updates = {k: crdt_key_updates[k] for k in sorted(crdt_key_updates)}
    canonical = canonical_json(
        {
            "primary_region": primary_region,
            "replica_regions": sorted_replicas,
            "crdt_key_updates": sorted_updates,
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class MultiRegionControlSyncRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_multiregion_sync_f77 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    primary_region TEXT NOT NULL,
                    replica_regions_json TEXT NOT NULL,
                    gdpr_eu_pinned INTEGER NOT NULL DEFAULT 1,
                    local_pop_hop_ms DOUBLE PRECISION NOT NULL,
                    pop_sla_met INTEGER NOT NULL DEFAULT 1,
                    split_brain_detected INTEGER NOT NULL DEFAULT 0,
                    crdt_merged_state_digest TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f77_tenant_region
                    ON jervis_world_multiregion_sync_f77
                    (tenant_id, primary_region, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "primary_region": row["primary_region"],
            "replica_regions": json.loads(row["replica_regions_json"]),
            "gdpr_eu_pinned": bool(row["gdpr_eu_pinned"]),
            "local_pop_hop_ms": row["local_pop_hop_ms"],
            "pop_sla_met": bool(row["pop_sla_met"]),
            "split_brain_detected": bool(row["split_brain_detected"]),
            "crdt_merged_state_digest": row["crdt_merged_state_digest"],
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
        payload: MultiRegionSyncRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        primary_region = payload.primary_region.strip().lower()
        replica_regions = [
            r.strip().lower() for r in payload.replica_regions if r.strip()
        ]

        if payload.gdpr_eu_pinned:
            if not primary_region.startswith("eu-"):
                raise Batch01ValidationError(
                    f"GDPR EU pin violation: primary_region '{primary_region}' "
                    "must start with 'eu-'."
                )
            for region in replica_regions:
                if not region.startswith("eu-"):
                    raise Batch01ValidationError(
                        f"GDPR EU pin violation: replica_region '{region}' "
                        "must start with 'eu-'."
                    )

        pop_sla_met = payload.local_pop_hop_ms < _POP_HOP_SLA_MS
        crdt_digest = _compute_crdt_digest(
            primary_region=primary_region,
            replica_regions=replica_regions,
            crdt_key_updates=payload.crdt_key_updates,
        )

        if payload.split_brain_detected:
            status = "crdt_reconciled"
        elif not pop_sla_met:
            status = "degraded"
        else:
            status = "synced"

        safe_payload = {
            "primary_region": primary_region,
            "replica_regions": sorted(replica_regions),
            "gdpr_eu_pinned": payload.gdpr_eu_pinned,
            "local_pop_hop_ms": payload.local_pop_hop_ms,
            "pop_sla_met": pop_sla_met,
            "split_brain_detected": payload.split_brain_detected,
            "crdt_key_updates": {
                k: payload.crdt_key_updates[k] for k in sorted(payload.crdt_key_updates)
            },
            "crdt_merged_state_digest": crdt_digest,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        replica_regions_json = canonical_json(sorted(replica_regions))

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_multiregion_sync_f77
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
            rec_id = f"f77_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_multiregion_sync_f77 (
                    id, tenant_id, idempotency_key, primary_region,
                    replica_regions_json, gdpr_eu_pinned, local_pop_hop_ms,
                    pop_sla_met, split_brain_detected, crdt_merged_state_digest,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    primary_region,
                    replica_regions_json,
                    1 if payload.gdpr_eu_pinned else 0,
                    payload.local_pop_hop_ms,
                    1 if pop_sla_met else 0,
                    1 if payload.split_brain_detected else 0,
                    crdt_digest,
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
                "SELECT * FROM jervis_world_multiregion_sync_f77 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_multiregion_sync_f77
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
                SELECT * FROM jervis_world_multiregion_sync_f77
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
        payload: MultiRegionSyncUpdateRequest,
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
                SELECT * FROM jervis_world_multiregion_sync_f77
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
                UPDATE jervis_world_multiregion_sync_f77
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
                "SELECT * FROM jervis_world_multiregion_sync_f77 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_multiregion_sync_f77
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
