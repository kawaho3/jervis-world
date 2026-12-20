"""R38-F36: Active-Active Multi-Region Geo-Replication.

Implements regional shard directory validation across supported cloud regions,
routing policy enforcement, duplicate/home-region overlap rejection (400), and
< 80ms global P95 edge-to-region TTFB SLA tracking.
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

EVENT_TYPE_F36 = "com.kestrel.r38.active_active_multi_region_geo_replication.v1"
MAX_EDGE_TTFB_MS = 80.0
ALLOWED_REGIONS: frozenset[str] = frozenset(
    {
        "us-east-1",
        "us-west-2",
        "eu-central-1",
        "eu-west-1",
        "ap-south-1",
        "ap-northeast-1",
    }
)
ALLOWED_ROUTING_POLICIES: frozenset[str] = frozenset(
    {
        "latency_based",
        "geo_pinned",
        "failover_only",
    }
)
ALLOWED_STATUSES: frozenset[str] = frozenset(
    {
        "active",
        "draining",
        "failover",
        "archived",
    }
)


class GeoReplicationCreateRequest(BaseModel):
    """Create and validate an active-active regional shard directory entry."""

    home_region: str = Field(..., min_length=2, max_length=32)
    replica_regions: list[str] = Field(default_factory=list, max_length=5)
    routing_policy: str = Field(default="latency_based", min_length=2, max_length=32)
    edge_ttfb_ms: float = Field(default=38.0, ge=0.0, le=30000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GeoReplicationUpdateRequest(BaseModel):
    """Optimistic-lock update for a regional shard directory entry."""

    expected_version: int = Field(..., ge=1)
    replica_regions: list[str] | None = Field(default=None, max_length=5)
    routing_policy: str | None = Field(default=None, min_length=2, max_length=32)
    edge_ttfb_ms: float | None = Field(default=None, ge=0.0, le=30000.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)


def validate_topology(
    *,
    home_region: str,
    replica_regions: list[str],
    routing_policy: str,
) -> list[str]:
    """Validate regions, non-overlap with home_region, and routing policy."""
    if routing_policy not in ALLOWED_ROUTING_POLICIES:
        raise Batch01ValidationError(
            f"Invalid routing_policy '{routing_policy}'. "
            f"Allowed: {sorted(ALLOWED_ROUTING_POLICIES)}."
        )
    if home_region not in ALLOWED_REGIONS:
        raise Batch01ValidationError(
            f"Unknown home_region '{home_region}'. Allowed: {sorted(ALLOWED_REGIONS)}."
        )

    seen: set[str] = set()
    normalized: list[str] = []
    for region in replica_regions:
        if region not in ALLOWED_REGIONS:
            raise Batch01ValidationError(
                f"Unknown replica region '{region}'. "
                f"Allowed: {sorted(ALLOWED_REGIONS)}."
            )
        if region == home_region:
            raise Batch01ValidationError(
                f"home_region '{home_region}' must not be duplicated in "
                "replica_regions."
            )
        if region in seen:
            raise Batch01ValidationError(
                f"Duplicate replica region '{region}' in replica_regions."
            )
        seen.add(region)
        normalized.append(region)
    return normalized


class GeoReplicationRepository:
    """SQLite WAL-backed repository for R38-F36 regional shard directories."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_regional_shard_directory_f36 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    home_region TEXT NOT NULL,
                    replica_regions_json TEXT NOT NULL,
                    routing_policy TEXT NOT NULL,
                    edge_ttfb_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f36_tenant_updated
                    ON jervis_world_regional_shard_directory_f36 (
                        tenant_id, updated_at
                    )
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "home_region": row["home_region"],
            "replica_regions": json.loads(row["replica_regions_json"]),
            "routing_policy": row["routing_policy"],
            "edge_ttfb_ms": row["edge_ttfb_ms"],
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
        payload: GeoReplicationCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_regional_shard_directory_f36 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            replicas = validate_topology(
                home_region=payload.home_region,
                replica_regions=payload.replica_regions,
                routing_policy=payload.routing_policy,
            )
            sla_met = 1 if payload.edge_ttfb_ms < MAX_EDGE_TTFB_MS else 0
            record_id = f"f36_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_regional_shard_directory_f36 (
                    id, tenant_id, idempotency_key, home_region,
                    replica_regions_json, routing_policy, edge_ttfb_ms,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.home_region,
                    canonical_json(replicas),
                    payload.routing_policy,
                    payload.edge_ttfb_ms,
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
                "SELECT * FROM jervis_world_regional_shard_directory_f36 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_regional_shard_directory_f36 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_regional_shard_directory_f36 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: GeoReplicationUpdateRequest,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_regional_shard_directory_f36 WHERE id = ?",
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

            new_status = payload.status if payload.status is not None else row["status"]
            if new_status not in ALLOWED_STATUSES:
                raise Batch01ValidationError(
                    f"Invalid status '{new_status}'. "
                    f"Allowed: {sorted(ALLOWED_STATUSES)}."
                )

            new_policy = (
                payload.routing_policy
                if payload.routing_policy is not None
                else row["routing_policy"]
            )
            raw_replicas = (
                payload.replica_regions
                if payload.replica_regions is not None
                else json.loads(row["replica_regions_json"])
            )
            new_replicas = validate_topology(
                home_region=row["home_region"],
                replica_regions=raw_replicas,
                routing_policy=new_policy,
            )
            new_ttfb = (
                payload.edge_ttfb_ms
                if payload.edge_ttfb_ms is not None
                else float(row["edge_ttfb_ms"])
            )
            new_sla_met = 1 if new_ttfb < MAX_EDGE_TTFB_MS else 0
            new_version = int(row["version"]) + 1
            replicas_json = canonical_json(new_replicas)
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}:{new_policy}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_regional_shard_directory_f36 "
                "SET replica_regions_json = ?, routing_policy = ?, "
                "edge_ttfb_ms = ?, sla_met = ?, status = ?, version = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    replicas_json,
                    new_policy,
                    new_ttfb,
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
                "SELECT * FROM jervis_world_regional_shard_directory_f36 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_regional_shard_directory_f36 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_regional_shard_directory_f36 WHERE id = ?",
                (item_id,),
            )
            return True
