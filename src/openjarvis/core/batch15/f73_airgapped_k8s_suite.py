"""R38-F73: Air-Gapped K8s/Docker Sovereign Suite."""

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

EVENT_TYPE_F73 = "com.kestrel.r38.airgapped_k8s_docker_sovereign_suite.v1"
DEPLOY_SLA_MINUTES = 20.0

ALLOWED_STATUSES = frozenset({"deployed_airgapped", "cve_blocked", "archived"})


class AirGappedSuiteRequest(BaseModel):
    cluster_name: str = Field(..., min_length=1, max_length=128)
    helm_chart_version: str = Field(default="1.15.0", min_length=1, max_length=64)
    fips_mode: bool = True
    air_gapped_zero_egress: bool = True
    offline_deploy_minutes: float = Field(default=12.5, ge=0.1, le=240.0)
    cve_critical_count: int = Field(default=0, ge=0)
    sbom_slsa_signed: bool = True


class AirGappedSuiteUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class AirGappedK8sSuiteRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_airgapped_k8s_f73 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    cluster_name TEXT NOT NULL,
                    helm_chart_version TEXT NOT NULL,
                    helm_chart_sha256 TEXT NOT NULL,
                    fips_mode INTEGER NOT NULL DEFAULT 1,
                    air_gapped_zero_egress INTEGER NOT NULL DEFAULT 1,
                    offline_deploy_minutes DOUBLE PRECISION NOT NULL,
                    deploy_sla_met INTEGER NOT NULL DEFAULT 1,
                    cve_critical_count INTEGER NOT NULL DEFAULT 0,
                    sbom_slsa_signed INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f73_tenant_cluster
                    ON jervis_world_airgapped_k8s_f73
                    (tenant_id, cluster_name, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "cluster_name": row["cluster_name"],
            "helm_chart_version": row["helm_chart_version"],
            "helm_chart_sha256": row["helm_chart_sha256"],
            "fips_mode": bool(row["fips_mode"]),
            "air_gapped_zero_egress": bool(row["air_gapped_zero_egress"]),
            "offline_deploy_minutes": float(row["offline_deploy_minutes"]),
            "deploy_sla_met": bool(row["deploy_sla_met"]),
            "cve_critical_count": int(row["cve_critical_count"]),
            "sbom_slsa_signed": bool(row["sbom_slsa_signed"]),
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
        payload: AirGappedSuiteRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        if not payload.fips_mode or not payload.air_gapped_zero_egress:
            raise Batch01ValidationError("FIPS and air-gap zero egress required")

        cluster_name = payload.cluster_name.strip()
        if not cluster_name:
            raise Batch01ValidationError("cluster_name must not be empty.")

        helm_chart_version = payload.helm_chart_version.strip()
        if not helm_chart_version:
            raise Batch01ValidationError("helm_chart_version must not be empty.")

        offline_deploy_minutes = float(payload.offline_deploy_minutes)
        cve_critical_count = int(payload.cve_critical_count)
        sbom_slsa_signed = bool(payload.sbom_slsa_signed)

        chart_seed = (
            f"{cluster_name}:{helm_chart_version}:r38+vllm+redis+clickhouse+r22"
        )
        helm_chart_sha256 = hashlib.sha256(chart_seed.encode("utf-8")).hexdigest()
        deploy_sla_met = offline_deploy_minutes < DEPLOY_SLA_MINUTES

        if cve_critical_count > 0 or not sbom_slsa_signed:
            status = "cve_blocked"
        else:
            status = "deployed_airgapped"

        safe_payload = {
            "cluster_name": cluster_name,
            "helm_chart_version": helm_chart_version,
            "helm_chart_sha256": helm_chart_sha256,
            "fips_mode": True,
            "air_gapped_zero_egress": True,
            "offline_deploy_minutes": offline_deploy_minutes,
            "deploy_sla_met": deploy_sla_met,
            "cve_critical_count": cve_critical_count,
            "sbom_slsa_signed": sbom_slsa_signed,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_airgapped_k8s_f73 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f73_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{cluster_name}:{helm_chart_version}:"
                f"{helm_chart_sha256}:{offline_deploy_minutes}:"
                f"{cve_critical_count}:{status}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_airgapped_k8s_f73 (
                    id, tenant_id, idempotency_key, cluster_name,
                    helm_chart_version, helm_chart_sha256, fips_mode,
                    air_gapped_zero_egress, offline_deploy_minutes,
                    deploy_sla_met, cve_critical_count, sbom_slsa_signed,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    cluster_name,
                    helm_chart_version,
                    helm_chart_sha256,
                    1,
                    1,
                    offline_deploy_minutes,
                    1 if deploy_sla_met else 0,
                    cve_critical_count,
                    1 if sbom_slsa_signed else 0,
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
                "SELECT * FROM jervis_world_airgapped_k8s_f73 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_airgapped_k8s_f73 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_airgapped_k8s_f73 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: AirGappedSuiteUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_airgapped_k8s_f73 "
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
                "UPDATE jervis_world_airgapped_k8s_f73 "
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
                "SELECT * FROM jervis_world_airgapped_k8s_f73 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_airgapped_k8s_f73 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
