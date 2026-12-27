"""R38-F37: Cross-Org Federated Sharing & Data Marketplace.

Implements feature-negotiated capability handshakes between organizations,
HMAC-SHA256 handshake signing + constant-time verification via the validated
platform signing secret, and < 50ms capability negotiation SLA tracking.
"""

from __future__ import annotations

import hashlib
import hmac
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

EVENT_TYPE_F37 = "com.kestrel.r38.cross_org_federated_sharing_data_marketplace.v1"
SUPPORTED_FEDERATION_CAPABILITIES = frozenset(
    {
        "dataset:read",
        "eval:benchmark_share",
        "mcp:tool_catalog",
        "cloudevents:relay",
        "rebac:federated_claims",
    }
)
MAX_NEGOTIATION_MS = 50.0


class FederationLinkCreateRequest(BaseModel):
    """Create a cross-org federated sharing link with capability negotiation."""

    partner_org_id: str = Field(..., min_length=3, max_length=100)
    offered_capabilities: list[str] = Field(..., min_length=1, max_length=12)
    partner_capabilities: list[str] = Field(..., min_length=1, max_length=12)
    negotiation_ms: float = Field(default=14.0, ge=0.0, le=5000.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FederationLinkUpdateRequest(BaseModel):
    """Optimistic-lock update for federation link status."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def sign_federation_handshake(
    *,
    signing_secret: str,
    tenant_id: str,
    partner_org_id: str,
    negotiated: list[str],
) -> str:
    """Compute HMAC-SHA256 signature over negotiated federation capabilities."""
    body = canonical_json(
        {
            "tenant_id": tenant_id,
            "partner_org_id": partner_org_id,
            "negotiated_capabilities": sorted(set(negotiated)),
        }
    )
    return hmac.new(
        signing_secret.encode("utf-8"),
        body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_federation_handshake(
    *,
    signing_secret: str,
    tenant_id: str,
    partner_org_id: str,
    negotiated: list[str],
    signature: str,
) -> bool:
    """Verify federation handshake signature in constant time."""
    expected = sign_federation_handshake(
        signing_secret=signing_secret,
        tenant_id=tenant_id,
        partner_org_id=partner_org_id,
        negotiated=negotiated,
    )
    return hmac.compare_digest(expected, signature)


class FederationLinksRepository:
    """SQLite WAL-backed repository for R38-F37 federation links."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_ecosystem_federation_links_f37 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    partner_org_id TEXT NOT NULL,
                    offered_capabilities_json TEXT NOT NULL,
                    negotiated_capabilities_json TEXT NOT NULL,
                    handshake_signature TEXT NOT NULL,
                    negotiation_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f37_tenant_updated
                    ON jervis_world_ecosystem_federation_links_f37
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "partner_org_id": row["partner_org_id"],
            "offered_capabilities": json.loads(row["offered_capabilities_json"]),
            "negotiated_capabilities": json.loads(row["negotiated_capabilities_json"]),
            "handshake_signature": row["handshake_signature"],
            "negotiation_ms": row["negotiation_ms"],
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
        payload: FederationLinkCreateRequest,
        signing_secret: str,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.partner_org_id == tenant_id:
            raise Batch01ValidationError(
                "Self-federation with identical tenant_id is disallowed."
            )
        unknown_offered = sorted(
            set(payload.offered_capabilities) - SUPPORTED_FEDERATION_CAPABILITIES
        )
        if unknown_offered:
            raise Batch01ValidationError(
                f"Unsupported capabilities offered: {unknown_offered}."
            )
        negotiated = sorted(
            set(payload.offered_capabilities) & set(payload.partner_capabilities)
        )
        if not negotiated:
            raise Batch01ValidationError(
                "Capability handshake failed: zero overlapping capabilities."
            )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            sig = sign_federation_handshake(
                signing_secret=signing_secret,
                tenant_id=tenant_id,
                partner_org_id=payload.partner_org_id,
                negotiated=negotiated,
            )
            sla_met = 1 if payload.negotiation_ms < MAX_NEGOTIATION_MS else 0
            record_id = f"f37_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{sig}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_ecosystem_federation_links_f37 (
                    id, tenant_id, idempotency_key, partner_org_id,
                    offered_capabilities_json, negotiated_capabilities_json,
                    handshake_signature, negotiation_ms, sla_met, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.partner_org_id,
                    canonical_json(sorted(set(payload.offered_capabilities))),
                    canonical_json(negotiated),
                    sig,
                    payload.negotiation_ms,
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
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: FederationLinkUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"active", "suspended", "revoked"}
        if payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE id = ?",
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
                "UPDATE jervis_world_ecosystem_federation_links_f37 "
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
                "SELECT * FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_ecosystem_federation_links_f37 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_ecosystem_federation_links_f37 WHERE id = ?",
                (item_id,),
            )
            return True
