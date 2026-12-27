"""R38-F27: SSO (SAML/OIDC), SCIM & Immutable Audit Log.

Implements atomic SCIM group-to-ReBAC tuple mapping, SAML/OIDC issuer validation,
a SHA-256 hash-chained immutable audit ledger (retained even after SCIM sync
deletion), and < 50ms SCIM-to-ReBAC tuple propagation SLA tracking.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    Transaction,
    database_for,
)

EVENT_TYPE_F27 = "com.kestrel.r38.sso_saml_oidc_scim_immutable_audit_log.v1"
VALID_PROTOCOLS = frozenset({"saml2", "oidc"})
VALID_ROLES = frozenset({"viewer", "editor", "admin", "owner"})
MAX_PROPAGATION_MS = 50.0


class SCIMSyncCreateRequest(BaseModel):
    """Create request mapping a SCIM group to atomic ReBAC tuples."""

    idp_protocol: str = Field(..., min_length=4, max_length=16)
    idp_issuer: str = Field(..., min_length=8, max_length=256)
    scim_group_id: str = Field(..., min_length=2, max_length=120)
    member_subjects: list[str] = Field(..., min_length=1, max_length=200)
    target_resource: str = Field(..., min_length=3, max_length=160)
    rebac_relation: str = Field(default="editor", min_length=2, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SCIMSyncUpdateRequest(BaseModel):
    """Optimistic-lock update for SCIM group membership or status."""

    expected_version: int = Field(..., ge=1)
    member_subjects: list[str] | None = Field(default=None, max_length=200)
    rebac_relation: str | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def map_scim_group_to_rebac_tuples(
    *,
    tenant_id: str,
    scim_group_id: str,
    member_subjects: list[str],
    target_resource: str,
    rebac_relation: str,
) -> tuple[list[dict[str, str]], float]:
    """Atomically expand SCIM group members into deterministic ReBAC tuples."""
    if rebac_relation not in VALID_ROLES:
        raise Batch01ValidationError(
            f"Invalid rebac_relation '{rebac_relation}'. "
            f"Allowed: {sorted(VALID_ROLES)}."
        )
    t0 = time.perf_counter()
    tuples = [
        {
            "tenant_id": tenant_id,
            "subject": f"user:{subject.strip()}",
            "relation": rebac_relation,
            "resource": target_resource,
            "via_group": f"scim_group:{scim_group_id}",
        }
        for subject in sorted({value.strip() for value in member_subjects})
        if subject.strip()
    ]
    if not tuples:
        raise Batch01ValidationError("member_subjects must contain valid identifiers.")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return tuples, elapsed_ms


class SSOSCIMRepository:
    """SQLite WAL-backed repository for R38-F27 SCIM sync & immutable audit log."""

    def __init__(self, db_path: RepositoryDatabase | str) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        self._degraded_tenants: set[str] = set()
        self.circuit_breaker = SlidingWindowCircuitBreaker()
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._db.transaction("platform:schema") as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_enterprise_scim_sync_f27 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    idp_protocol TEXT NOT NULL,
                    idp_issuer TEXT NOT NULL,
                    scim_group_id TEXT NOT NULL,
                    rebac_tuples_json TEXT NOT NULL,
                    propagation_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f27_tenant_updated
                    ON jervis_world_enterprise_scim_sync_f27 (tenant_id, updated_at)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_enterprise_audit_ledger_f27 (
                    seq BIGINT NOT NULL PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    sync_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at DOUBLE PRECISION NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f27_audit_tenant
                    ON jervis_world_enterprise_audit_ledger_f27 (tenant_id, seq)
                """
            )

    def _append_audit(
        self,
        conn: Transaction,
        *,
        tenant_id: str,
        sync_id: str,
        action: str,
        detail: dict[str, Any],
    ) -> str:
        # Allocation and append share one transaction. The original SQLite
        # table has a global primary key, including on upgraded installations.
        if conn.postgres:
            conn.execute("SELECT pg_advisory_xact_lock(382027)")
        sequence = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 AS n "
            "FROM jervis_world_enterprise_audit_ledger_f27"
        ).fetchone()["n"]
        prev_row = conn.execute(
            "SELECT entry_hash FROM jervis_world_enterprise_audit_ledger_f27 "
            "WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else "0" * 64
        detail_json = canonical_json(detail)
        entry_hash = hashlib.sha256(
            f"{prev_hash}:{tenant_id}:{sync_id}:{action}:{detail_json}".encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO jervis_world_enterprise_audit_ledger_f27 (
                seq, tenant_id, sync_id, action, prev_hash, entry_hash,
                detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sequence,
                tenant_id,
                sync_id,
                action,
                prev_hash,
                entry_hash,
                detail_json,
                time.time(),
            ),
        )
        return entry_hash

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "idp_protocol": row["idp_protocol"],
            "idp_issuer": row["idp_issuer"],
            "scim_group_id": row["scim_group_id"],
            "rebac_tuples": json.loads(row["rebac_tuples_json"]),
            "propagation_ms": row["propagation_ms"],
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
        payload: SCIMSyncCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        proto = payload.idp_protocol.lower()
        if proto not in VALID_PROTOCOLS:
            raise Batch01ValidationError(
                f"Unsupported idp_protocol '{payload.idp_protocol}'. "
                f"Allowed: {sorted(VALID_PROTOCOLS)}."
            )
        try:
            issuer = urlsplit(payload.idp_issuer)
            port = issuer.port
        except ValueError as exc:
            raise Batch01ValidationError("Malformed issuer") from exc
        if (
            issuer.scheme != "https"
            or not issuer.hostname
            or issuer.username is not None
            or issuer.query
            or issuer.fragment
            or port == 0
            or any(ch.isspace() or ch == "\\" for ch in payload.idp_issuer)
        ):
            raise Batch01ValidationError("idp_issuer must use https://.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._db.transaction(f"f27:{tenant_id}") as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            tuples, prop_ms = map_scim_group_to_rebac_tuples(
                tenant_id=tenant_id,
                scim_group_id=payload.scim_group_id,
                member_subjects=payload.member_subjects,
                target_resource=payload.target_resource,
                rebac_relation=payload.rebac_relation,
            )
            sla_met = 1 if prop_ms < MAX_PROPAGATION_MS else 0
            record_id = f"f27_{uuid.uuid4().hex[:16]}"
            entry_hash = self._append_audit(
                conn,
                tenant_id=tenant_id,
                sync_id=record_id,
                action="scim_group_synced",
                detail={
                    "idp_protocol": proto,
                    "scim_group_id": payload.scim_group_id,
                    "tuple_count": len(tuples),
                },
            )
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_enterprise_scim_sync_f27 (
                    id, tenant_id, idempotency_key, idp_protocol, idp_issuer,
                    scim_group_id, rebac_tuples_json, propagation_ms, sla_met,
                    status, version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    proto,
                    payload.idp_issuer,
                    payload.scim_group_id,
                    canonical_json(tuples),
                    prop_ms,
                    sla_met,
                    "synced",
                    1,
                    canonical_json(
                        {
                            "target_resource": payload.target_resource,
                            "rebac_relation": payload.rebac_relation,
                            "metadata": payload.metadata,
                        }
                    ),
                    payload_hash,
                    entry_hash,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def verify_ledger(self, tenant_id: str) -> bool:
        """Verify links in sequence within a single consistent read snapshot."""
        previous = "0" * 64
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_enterprise_audit_ledger_f27 "
                "WHERE tenant_id=? ORDER BY seq",
                (tenant_id,),
            )
            for row in rows:
                material = (
                    f"{previous}:{tenant_id}:{row['sync_id']}:"
                    f"{row['action']}:{row['detail_json']}"
                )
                expected = hashlib.sha256(material.encode()).hexdigest()
                if row["prev_hash"] != previous or row["entry_hash"] != expected:
                    return False
                previous = expected
        return True

    def list_audit_ledger(
        self, tenant_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_enterprise_audit_ledger_f27 "
                "WHERE tenant_id = ? ORDER BY seq ASC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [
            {
                "seq": r["seq"],
                "tenant_id": r["tenant_id"],
                "sync_id": r["sync_id"],
                "action": r["action"],
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
                "detail": json.loads(r["detail_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: SCIMSyncUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"synced", "paused", "revoked", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._db.transaction(f"f27:{tenant_id}") as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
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

            if row["status"] in ("revoked", "archived"):
                raise Batch01ConflictError("Terminated mapping requires a new sync")
            stored = json.loads(row["payload_json"])
            # Earlier versions stored subjects only in the expanded grants.
            stored.setdefault(
                "member_subjects",
                [
                    grant["subject"].removeprefix("user:")
                    for grant in json.loads(row["rebac_tuples_json"])
                ],
            )
            new_status = payload.status or row["status"]
            if payload.member_subjects is not None:
                stored["member_subjects"] = payload.member_subjects
            if payload.rebac_relation is not None:
                stored["rebac_relation"] = payload.rebac_relation
            if new_status in ("revoked", "archived") or not stored["member_subjects"]:
                tuples, prop_ms = [], 0.0
                stored["member_subjects"] = []
            else:
                tuples, prop_ms = map_scim_group_to_rebac_tuples(
                    tenant_id=tenant_id,
                    scim_group_id=row["scim_group_id"],
                    member_subjects=stored["member_subjects"],
                    target_resource=stored["target_resource"],
                    rebac_relation=stored["rebac_relation"],
                )
                if new_status == "paused":
                    tuples = []
            new_version = int(row["version"]) + 1
            entry_hash = self._append_audit(
                conn,
                tenant_id=tenant_id,
                sync_id=item_id,
                action="scim_group_updated",
                detail={
                    "version": new_version,
                    "status": new_status,
                    "tuples_sha256": hashlib.sha256(
                        canonical_json(tuples).encode()
                    ).hexdigest(),
                },
            )
            conn.execute(
                "UPDATE jervis_world_enterprise_scim_sync_f27 "
                "SET payload_json=?,sla_met=?,rebac_tuples_json = ?, "
                "propagation_ms = ?, status = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    canonical_json(stored),
                    int(prop_ms <= MAX_PROPAGATION_MS),
                    canonical_json(tuples),
                    prop_ms,
                    new_status,
                    new_version,
                    entry_hash,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._db.transaction(f"f27:{tenant_id}") as conn:
            row = conn.execute(
                "SELECT tenant_id, scim_group_id "
                "FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            self._append_audit(
                conn,
                tenant_id=tenant_id,
                sync_id=item_id,
                action="scim_group_deleted",
                detail={"scim_group_id": row["scim_group_id"]},
            )
            conn.execute(
                "DELETE FROM jervis_world_enterprise_scim_sync_f27 WHERE id = ?",
                (item_id,),
            )
            return True
