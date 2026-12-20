"""R38-F65: Local Ollama/Llama.cpp Edge Mesh."""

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

EVENT_TYPE_F65 = "com.kestrel.r38.local_ollama_llamacpp_edge_mesh.v1"
_ALLOWED_STATUSES = frozenset({"routed_local", "rerouted", "archived"})


class EdgeMeshRouteRequest(BaseModel):
    model_gguf: str = Field(..., min_length=3, max_length=128)
    peer_nodes: list[str] = Field(..., min_length=1, max_length=64)
    dropped_peer_id: str = Field(default="", max_length=128)
    pooled_tok_per_sec: float = Field(default=52.0, gt=0.0, le=5000.0)
    mtls_verified: bool = True
    allow_cloud_egress: bool = False


class EdgeMeshUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class LocalEdgeMeshRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_edge_mesh_f65 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    model_gguf TEXT NOT NULL,
                    peer_nodes_json TEXT NOT NULL,
                    selected_peer_id TEXT NOT NULL,
                    dropped_peer_id TEXT NOT NULL,
                    seamless_retry_used INTEGER NOT NULL DEFAULT 0,
                    pooled_tok_per_sec DOUBLE PRECISION NOT NULL,
                    throughput_sla_met INTEGER NOT NULL DEFAULT 1,
                    mtls_verified INTEGER NOT NULL DEFAULT 1,
                    on_device_only INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f65_tenant_model
                    ON jervis_world_edge_mesh_f65
                    (tenant_id, model_gguf, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "model_gguf": row["model_gguf"],
            "peer_nodes": json.loads(row["peer_nodes_json"]),
            "selected_peer_id": row["selected_peer_id"],
            "dropped_peer_id": row["dropped_peer_id"],
            "seamless_retry_used": bool(row["seamless_retry_used"]),
            "pooled_tok_per_sec": row["pooled_tok_per_sec"],
            "throughput_sla_met": bool(row["throughput_sla_met"]),
            "mtls_verified": bool(row["mtls_verified"]),
            "on_device_only": bool(row["on_device_only"]),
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
        payload: EdgeMeshRouteRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.allow_cloud_egress:
            raise Batch01ValidationError(
                "100% on-device privacy policy violated: cloud egress forbidden."
            )
        if not payload.mtls_verified:
            raise Batch01ValidationError(
                "Zero-config mTLS peer verification is required."
            )
        clean_peers = [p.strip() for p in payload.peer_nodes if p.strip()]
        if not clean_peers:
            raise Batch01ValidationError("At least one local mTLS peer is required.")

        dropped = payload.dropped_peer_id.strip()
        healthy_peers = [p for p in clean_peers if p != dropped]
        if not healthy_peers:
            raise Batch01ValidationError("No healthy mTLS edge peers available.")

        seamless_retry = bool(dropped and dropped in clean_peers)
        selected_peer = healthy_peers[0]
        throughput_sla_met = payload.pooled_tok_per_sec >= 40.0
        status = "rerouted" if seamless_retry else "routed_local"

        safe_payload = {
            "model_gguf": payload.model_gguf.strip(),
            "peer_nodes": clean_peers,
            "selected_peer_id": selected_peer,
            "dropped_peer_id": dropped,
            "seamless_retry_used": seamless_retry,
            "pooled_tok_per_sec": payload.pooled_tok_per_sec,
            "throughput_sla_met": throughput_sla_met,
            "mtls_verified": True,
            "on_device_only": True,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_edge_mesh_f65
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
            rec_id = f"f65_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_edge_mesh_f65 (
                    id, tenant_id, idempotency_key, model_gguf,
                    peer_nodes_json, selected_peer_id, dropped_peer_id,
                    seamless_retry_used, pooled_tok_per_sec, throughput_sla_met,
                    mtls_verified, on_device_only, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.model_gguf.strip(),
                    json.dumps(clean_peers),
                    selected_peer,
                    dropped,
                    1 if seamless_retry else 0,
                    payload.pooled_tok_per_sec,
                    1 if throughput_sla_met else 0,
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
                "SELECT * FROM jervis_world_edge_mesh_f65 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_edge_mesh_f65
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
                SELECT * FROM jervis_world_edge_mesh_f65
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
        payload: EdgeMeshUpdateRequest,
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
                SELECT * FROM jervis_world_edge_mesh_f65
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
                f"{record_id}:{tenant_id}:{row['payload_hash']}:{new_status}:{next_version}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                """
                UPDATE jervis_world_edge_mesh_f65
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
                "SELECT * FROM jervis_world_edge_mesh_f65 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_edge_mesh_f65
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
