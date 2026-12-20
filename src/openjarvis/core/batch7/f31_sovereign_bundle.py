"""R38-F31: Air-Gapped Sovereign Docker/Helm Bundle.

Implements pinned OCI image digest verification (rejecting floating tags),
air-gapped egress policy enforcement, deterministic GitOps reconciliation
manifest SHA-256 computation, and < 90s cold cluster boot SLA tracking backed
by SQLite WAL.
"""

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

EVENT_TYPE_F31 = "com.kestrel.r38.air_gapped_sovereign_docker_helm_bundle.v1"
MAX_COLD_BOOT_SECONDS = 90.0
ALLOWED_STATUSES = frozenset(
    {"staged", "verified", "deployed", "rolled_back", "archived"}
)
_DIGEST_RE = re.compile(r"^(?P<ref>[^@\s]+)@sha256:(?P<hex>[0-9a-fA-F]{64})$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")


class SovereignBundleCreateRequest(BaseModel):
    """Create request to validate and register an air-gapped sovereign bundle."""

    release_tag: str = Field(..., min_length=1, max_length=128)
    helm_chart_version: str = Field(..., min_length=1, max_length=64)
    air_gapped: bool = Field(default=True)
    allow_egress: bool = Field(default=False)
    image_digests: list[str] = Field(..., min_length=1)
    cold_boot_seconds: float = Field(default=0.0, ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SovereignBundleUpdateRequest(BaseModel):
    """Optimistic-lock update for a sovereign bundle release record."""

    expected_version: int = Field(..., ge=1)
    release_tag: str | None = Field(default=None, min_length=1, max_length=128)
    helm_chart_version: str | None = Field(default=None, min_length=1, max_length=64)
    air_gapped: bool | None = None
    allow_egress: bool | None = None
    image_digests: list[str] | None = None
    cold_boot_seconds: float | None = Field(default=None, ge=0.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)


def validate_egress_policy(*, air_gapped: bool, allow_egress: bool) -> None:
    """Reject egress-enabled configurations when air-gapped mode is active."""
    if air_gapped and allow_egress:
        raise Batch01ValidationError(
            "External registry egress is forbidden when air_gapped=True."
        )


def validate_helm_chart_version(version: str) -> str:
    """Validate semantic version format for a Helm chart release."""
    cleaned = version.strip()
    if not cleaned or not _SEMVER_RE.fullmatch(cleaned):
        raise Batch01ValidationError(
            f"Invalid helm_chart_version '{version}'; expected semver."
        )
    return cleaned


def validate_image_digests(image_digests: list[str]) -> list[str]:
    """Validate that every OCI image reference uses a pinned sha256 digest."""
    if not image_digests:
        raise Batch01ValidationError("image_digests must contain at least one entry.")
    normalized: list[str] = []
    for idx, raw in enumerate(image_digests):
        if not isinstance(raw, str):
            raise Batch01ValidationError(f"image_digests[{idx}] must be a string.")
        entry = raw.strip()
        if not entry:
            raise Batch01ValidationError(f"image_digests[{idx}] must not be empty.")
        if entry.endswith(":latest") or ":latest@" in entry:
            raise Batch01ValidationError(
                f"Floating ':latest' tag forbidden in image_digests[{idx}]: {entry}."
            )
        match = _DIGEST_RE.fullmatch(entry)
        if match is None:
            raise Batch01ValidationError(
                f"image_digests[{idx}] must be pinned with @sha256:<64 hex chars>."
            )
        ref = match.group("ref")
        digest_hex = match.group("hex").lower()
        normalized.append(f"{ref}@sha256:{digest_hex}")
    return sorted(normalized)


def compute_reconcile_manifest_sha256(
    *,
    release_tag: str,
    helm_chart_version: str,
    image_digests: list[str],
) -> str:
    """Compute deterministic GitOps reconciliation manifest SHA-256."""
    manifest = {
        "release_tag": release_tag.strip(),
        "helm_chart_version": helm_chart_version.strip(),
        "image_digests": sorted(image_digests),
    }
    encoded = canonical_json(manifest).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class SovereignBundleRepository:
    """SQLite WAL-backed repository for R38-F31 sovereign bundle releases."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_deployment_release_meta_f31 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    release_tag TEXT NOT NULL,
                    helm_chart_version TEXT NOT NULL,
                    air_gapped INTEGER NOT NULL DEFAULT 1,
                    image_digests_json TEXT NOT NULL,
                    reconcile_manifest_sha256 TEXT NOT NULL,
                    cold_boot_seconds DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f31_tenant_updated
                    ON jervis_world_deployment_release_meta_f31
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "release_tag": row["release_tag"],
            "helm_chart_version": row["helm_chart_version"],
            "air_gapped": bool(row["air_gapped"]),
            "image_digests": json.loads(row["image_digests_json"]),
            "reconcile_manifest_sha256": row["reconcile_manifest_sha256"],
            "cold_boot_seconds": row["cold_boot_seconds"],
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
        payload: SovereignBundleCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_deployment_release_meta_f31 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            validate_egress_policy(
                air_gapped=payload.air_gapped,
                allow_egress=payload.allow_egress,
            )
            chart_version = validate_helm_chart_version(payload.helm_chart_version)
            release_tag = payload.release_tag.strip()
            if not release_tag:
                raise Batch01ValidationError("release_tag must not be empty.")
            sorted_digests = validate_image_digests(payload.image_digests)
            digests_json = canonical_json(sorted_digests)
            manifest_sha = compute_reconcile_manifest_sha256(
                release_tag=release_tag,
                helm_chart_version=chart_version,
                image_digests=sorted_digests,
            )
            sla_met = 1 if payload.cold_boot_seconds < MAX_COLD_BOOT_SECONDS else 0

            record_id = f"f31_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{release_tag}:"
                f"{chart_version}:{manifest_sha}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_deployment_release_meta_f31 (
                    id, tenant_id, idempotency_key, release_tag,
                    helm_chart_version, air_gapped, image_digests_json,
                    reconcile_manifest_sha256, cold_boot_seconds, sla_met,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    release_tag,
                    chart_version,
                    1 if payload.air_gapped else 0,
                    digests_json,
                    manifest_sha,
                    payload.cold_boot_seconds,
                    sla_met,
                    "verified",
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
                "SELECT * FROM jervis_world_deployment_release_meta_f31 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_deployment_release_meta_f31 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_deployment_release_meta_f31 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: SovereignBundleUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_deployment_release_meta_f31 WHERE id = ?",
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

            existing_payload = json.loads(row["payload_json"])
            new_air_gapped = (
                payload.air_gapped
                if payload.air_gapped is not None
                else bool(row["air_gapped"])
            )
            new_allow_egress = (
                payload.allow_egress
                if payload.allow_egress is not None
                else bool(existing_payload.get("allow_egress", False))
            )
            validate_egress_policy(
                air_gapped=new_air_gapped,
                allow_egress=new_allow_egress,
            )

            new_release_tag = (
                payload.release_tag.strip()
                if payload.release_tag is not None
                else str(row["release_tag"])
            )
            if not new_release_tag:
                raise Batch01ValidationError("release_tag must not be empty.")

            new_chart_version = (
                validate_helm_chart_version(payload.helm_chart_version)
                if payload.helm_chart_version is not None
                else str(row["helm_chart_version"])
            )
            new_digests = (
                validate_image_digests(payload.image_digests)
                if payload.image_digests is not None
                else json.loads(row["image_digests_json"])
            )
            new_digests_json = canonical_json(new_digests)
            new_manifest_sha = compute_reconcile_manifest_sha256(
                release_tag=new_release_tag,
                helm_chart_version=new_chart_version,
                image_digests=new_digests,
            )
            new_boot_s = (
                payload.cold_boot_seconds
                if payload.cold_boot_seconds is not None
                else float(row["cold_boot_seconds"])
            )
            new_sla_met = 1 if new_boot_s < MAX_COLD_BOOT_SECONDS else 0
            new_status = payload.status or str(row["status"])
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_release_tag}:"
                f"{new_chart_version}:{new_manifest_sha}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_deployment_release_meta_f31 "
                "SET release_tag = ?, helm_chart_version = ?, air_gapped = ?, "
                "image_digests_json = ?, reconcile_manifest_sha256 = ?, "
                "cold_boot_seconds = ?, sla_met = ?, status = ?, version = ?, "
                "audit_checksum = ?, updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_release_tag,
                    new_chart_version,
                    1 if new_air_gapped else 0,
                    new_digests_json,
                    new_manifest_sha,
                    new_boot_s,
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
                "SELECT * FROM jervis_world_deployment_release_meta_f31 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_deployment_release_meta_f31 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_deployment_release_meta_f31 WHERE id = ?",
                (item_id,),
            )
            return True
