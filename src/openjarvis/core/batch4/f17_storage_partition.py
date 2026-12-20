"""R38-F17: Postgres/Object-Store Partitioning & Backup.

Implements deterministic tenant-hash + time-range partitioning and backup
manifest catalog management persisted in SQLite WAL with SHA-256 audit
checksums, idempotency, optimistic locking, and per-tenant rate limiting
and circuit breaking.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F17 = "com.kestrel.r38.postgres_object_store_partitioning_backup.v1"
ALLOWED_URI_SCHEMES = ("s3://", "gs://", "az://")
ALLOWED_STATUSES = {
    "CATALOGED",
    "BACKUP_PENDING",
    "BACKED_UP",
    "ARCHIVED",
    "RESTORING",
    "FAILED",
}


class StoragePartitionCreateRequest(BaseModel):
    """Create request for an R38-F17 storage partition & backup entry."""

    table_name: str = Field(..., min_length=2, max_length=128)
    partition_key: str = Field(..., min_length=1, max_length=256)
    bucket_count: int = Field(default=16, ge=1, le=4096)
    time_range_label: str = Field(..., min_length=2, max_length=64)
    object_store_uri: str = Field(..., min_length=6, max_length=1024)
    estimated_rows: int = Field(default=0, ge=0)
    retention_days: int = Field(default=90, ge=1, le=3650)
    metadata: dict[str, Any] = Field(default_factory=dict)


class StoragePartitionUpdateRequest(BaseModel):
    """Optimistic-lock update request for an R38-F17 partition entry."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    object_store_uri: str | None = Field(default=None, min_length=6, max_length=1024)
    estimated_rows: int | None = Field(default=None, ge=0)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    metadata: dict[str, Any] | None = None


def validate_object_store_uri(uri: str) -> str:
    """Validate that object_store_uri uses an allowed cloud storage scheme."""
    cleaned = uri.strip()
    if not any(cleaned.startswith(scheme) for scheme in ALLOWED_URI_SCHEMES):
        allowed = ", ".join(ALLOWED_URI_SCHEMES)
        raise Batch01ValidationError(
            f"Invalid object_store_uri scheme. Must begin with one of: {allowed}."
        )
    return cleaned


def compute_partition_bucket(
    *,
    tenant_id: str,
    partition_key: str,
    bucket_count: int = 16,
) -> int:
    """Compute deterministic tenant-hash partition bucket index."""
    if bucket_count < 1:
        raise Batch01ValidationError("bucket_count must be >= 1.")
    raw = f"{tenant_id}:{partition_key}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return int(digest[:8], 16) % bucket_count


def compute_backup_manifest_hash(
    *,
    table_name: str,
    partition_bucket: int,
    time_range_label: str,
    object_store_uri: str,
    estimated_rows: int,
) -> str:
    """Compute canonical SHA-256 hash over partition backup metadata."""
    manifest = {
        "table_name": table_name,
        "partition_bucket": partition_bucket,
        "time_range_label": time_range_label,
        "object_store_uri": object_store_uri,
        "estimated_rows": estimated_rows,
    }
    return hashlib.sha256(canonical_json(manifest).encode("utf-8")).hexdigest()


class StoragePartitionRepository:
    """SQLite WAL-backed repository for R38-F17 partition catalog entries."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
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
                CREATE TABLE IF NOT EXISTS jervis_world_storage_partition_catalog_f17 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    table_name TEXT NOT NULL,
                    partition_key TEXT NOT NULL,
                    partition_bucket INTEGER NOT NULL,
                    bucket_count INTEGER NOT NULL DEFAULT 16,
                    time_range_label TEXT NOT NULL,
                    backup_manifest_hash TEXT NOT NULL,
                    object_store_uri TEXT NOT NULL,
                    estimated_rows INTEGER NOT NULL DEFAULT 0,
                    retention_days INTEGER NOT NULL DEFAULT 90,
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
                CREATE INDEX IF NOT EXISTS idx_f17_tenant_updated
                    ON jervis_world_storage_partition_catalog_f17
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "table_name": row["table_name"],
            "partition_key": row["partition_key"],
            "partition_bucket": row["partition_bucket"],
            "bucket_count": row["bucket_count"],
            "time_range_label": row["time_range_label"],
            "backup_manifest_hash": row["backup_manifest_hash"],
            "object_store_uri": row["object_store_uri"],
            "estimated_rows": row["estimated_rows"],
            "retention_days": row["retention_days"],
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
        payload: StoragePartitionCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        validated_uri = validate_object_store_uri(payload.object_store_uri)
        payload_dict = payload.model_dump()
        payload_dict["object_store_uri"] = validated_uri
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_storage_partition_catalog_f17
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

            partition_bucket = compute_partition_bucket(
                tenant_id=tenant_id,
                partition_key=payload.partition_key,
                bucket_count=payload.bucket_count,
            )
            backup_manifest_hash = compute_backup_manifest_hash(
                table_name=payload.table_name,
                partition_bucket=partition_bucket,
                time_range_label=payload.time_range_label,
                object_store_uri=validated_uri,
                estimated_rows=payload.estimated_rows,
            )
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
                self.circuit_breaker.record_success(tenant_id)

            record_id = f"f17_{uuid.uuid4().hex[:16]}"
            now = time.time()
            status = "CATALOGED"
            stored_payload = {
                **payload_dict,
                "partition_bucket": partition_bucket,
                "backup_manifest_hash": backup_manifest_hash,
            }
            stored_json = canonical_json(stored_payload)
            audit_raw = (
                f"{record_id}:{tenant_id}:{payload_hash}:{backup_manifest_hash}"
            ).encode("utf-8")
            audit_checksum = hashlib.sha256(audit_raw).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_storage_partition_catalog_f17 (
                    id, tenant_id, idempotency_key, table_name, partition_key,
                    partition_bucket, bucket_count, time_range_label,
                    backup_manifest_hash, object_store_uri, estimated_rows,
                    retention_days, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.table_name,
                    payload.partition_key,
                    partition_bucket,
                    payload.bucket_count,
                    payload.time_range_label,
                    backup_manifest_hash,
                    validated_uri,
                    payload.estimated_rows,
                    payload.retention_days,
                    status,
                    1,
                    stored_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_storage_partition_catalog_f17 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_storage_partition_catalog_f17
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_storage_partition_catalog_f17 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: StoragePartitionUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        new_uri: str | None = None
        if payload.object_store_uri is not None:
            new_uri = validate_object_store_uri(payload.object_store_uri)

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_storage_partition_catalog_f17 WHERE id = ?",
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

            current_payload = json.loads(row["payload_json"])
            effective_uri = new_uri or row["object_store_uri"]
            effective_rows = (
                payload.estimated_rows
                if payload.estimated_rows is not None
                else row["estimated_rows"]
            )
            effective_retention = (
                payload.retention_days
                if payload.retention_days is not None
                else row["retention_days"]
            )
            new_status = payload.status or row["status"]
            if payload.metadata is not None:
                current_payload["metadata"] = payload.metadata
            current_payload["object_store_uri"] = effective_uri
            current_payload["estimated_rows"] = effective_rows
            current_payload["retention_days"] = effective_retention

            new_manifest_hash = compute_backup_manifest_hash(
                table_name=row["table_name"],
                partition_bucket=row["partition_bucket"],
                time_range_label=row["time_range_label"],
                object_store_uri=effective_uri,
                estimated_rows=effective_rows,
            )
            current_payload["backup_manifest_hash"] = new_manifest_hash

            new_version = int(row["version"]) + 1
            now = time.time()
            new_json = canonical_json(current_payload)
            audit_raw = (
                f"{item_id}:{tenant_id}:{new_version}:{new_status}:{new_manifest_hash}"
            ).encode("utf-8")
            new_checksum = hashlib.sha256(audit_raw).hexdigest()

            conn.execute(
                """
                UPDATE jervis_world_storage_partition_catalog_f17
                SET object_store_uri = ?, estimated_rows = ?, retention_days = ?,
                    backup_manifest_hash = ?, status = ?, version = ?,
                    payload_json = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND version = ?
                """,
                (
                    effective_uri,
                    effective_rows,
                    effective_retention,
                    new_manifest_hash,
                    new_status,
                    new_version,
                    new_json,
                    new_checksum,
                    now,
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_storage_partition_catalog_f17 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT tenant_id FROM jervis_world_storage_partition_catalog_f17
                WHERE id = ?
                """,
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_storage_partition_catalog_f17 WHERE id = ?",
                (item_id,),
            )
            return True
