"""R38-F56: R28 Geo-Pinned Sovereign Egress."""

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

EVENT_TYPE_F56 = "com.kestrel.r38.r28_geo_pinned_sovereign_egress.v1"
FAILOVER_LATENCY_THRESHOLD_MS = 250.0

REGIME_APPROVED_ISO_POOLS: dict[str, frozenset[str]] = {
    "GDPR": frozenset({"DE", "FR", "NL", "IE", "SE", "FI"}),
    "DPDP": frozenset({"IN"}),
    "SAMA": frozenset({"SA"}),
}

ALLOWED_STATUSES = frozenset({"routed", "pool_failover", "archived"})


class GeoEgressRouteRequest(BaseModel):
    compliance_regime: str = Field(..., min_length=4, max_length=8)
    allowed_iso_countries: list[str] = Field(..., min_length=1)
    target_iso_country: str = Field(..., min_length=2, max_length=2)
    provider_endpoint: str = Field(..., min_length=3, max_length=512)
    tunnel_latency_ms: float = Field(..., ge=0.0)


class GeoEgressUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class GeoSovereignEgressRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_geo_egress_f56 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    compliance_regime TEXT NOT NULL,
                    allowed_iso_countries_json TEXT NOT NULL,
                    target_iso_country TEXT NOT NULL,
                    tunnel_node TEXT NOT NULL,
                    regional_pool TEXT NOT NULL,
                    tunnel_latency_ms DOUBLE PRECISION NOT NULL,
                    regional_pool_failover INTEGER NOT NULL DEFAULT 0,
                    provider_endpoint TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f56_tenant_regime
                    ON jervis_world_geo_egress_f56
                    (tenant_id, compliance_regime, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "compliance_regime": row["compliance_regime"],
            "allowed_iso_countries": json.loads(row["allowed_iso_countries_json"]),
            "target_iso_country": row["target_iso_country"],
            "tunnel_node": row["tunnel_node"],
            "regional_pool": row["regional_pool"],
            "tunnel_latency_ms": float(row["tunnel_latency_ms"]),
            "regional_pool_failover": bool(row["regional_pool_failover"]),
            "provider_endpoint": row["provider_endpoint"],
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
        payload: GeoEgressRouteRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        regime = payload.compliance_regime.strip().upper()
        approved_pool = REGIME_APPROVED_ISO_POOLS.get(regime)
        if approved_pool is None:
            raise Batch01ValidationError(
                f"Unsupported compliance_regime '{payload.compliance_regime}'. "
                f"Allowed: {sorted(REGIME_APPROVED_ISO_POOLS)}."
            )

        tenant_allowed = sorted(
            {c.strip().upper() for c in payload.allowed_iso_countries if c.strip()}
        )
        if not tenant_allowed:
            raise Batch01ValidationError(
                "allowed_iso_countries must contain at least one ISO country code."
            )

        target_iso = payload.target_iso_country.strip().upper()
        if target_iso not in approved_pool or target_iso not in tenant_allowed:
            raise Batch01ValidationError(
                f"Unapproved geo exit blocked: '{target_iso}' is not permitted by "
                f"regime '{regime}' and tenant allowlist."
            )

        endpoint = payload.provider_endpoint.strip()
        if not endpoint:
            raise Batch01ValidationError("provider_endpoint must not be empty.")

        latency_ms = float(payload.tunnel_latency_ms)
        regional_pool_failover = latency_ms > FAILOVER_LATENCY_THRESHOLD_MS
        if regional_pool_failover:
            tunnel_node = f"r28-pool-{target_iso.lower()}-edge"
            status = "pool_failover"
        else:
            tunnel_node = f"r28-iso-{target_iso.lower()}-primary"
            status = "routed"

        regional_pool = f"r28-{regime.lower()}-pool"
        allowed_iso_json = canonical_json(tenant_allowed)
        safe_payload = {
            "compliance_regime": regime,
            "allowed_iso_countries": tenant_allowed,
            "target_iso_country": target_iso,
            "tunnel_node": tunnel_node,
            "regional_pool": regional_pool,
            "tunnel_latency_ms": latency_ms,
            "regional_pool_failover": regional_pool_failover,
            "provider_endpoint": endpoint,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_geo_egress_f56 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f56_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{regime}:{target_iso}:{tunnel_node}".encode(
                    "utf-8"
                )
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_geo_egress_f56 (
                    id, tenant_id, idempotency_key, compliance_regime,
                    allowed_iso_countries_json, target_iso_country,
                    tunnel_node, regional_pool, tunnel_latency_ms,
                    regional_pool_failover, provider_endpoint, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    regime,
                    allowed_iso_json,
                    target_iso,
                    tunnel_node,
                    regional_pool,
                    latency_ms,
                    1 if regional_pool_failover else 0,
                    endpoint,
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
                "SELECT * FROM jervis_world_geo_egress_f56 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_geo_egress_f56 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_geo_egress_f56 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: GeoEgressUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_geo_egress_f56 "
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
                "UPDATE jervis_world_geo_egress_f56 "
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
                "SELECT * FROM jervis_world_geo_egress_f56 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_geo_egress_f56 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
