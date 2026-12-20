"""R38-F72: Desktop Local AI Hub (Tauri + Llama.cpp)."""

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

EVENT_TYPE_F72 = "com.kestrel.r38.desktop_local_ai_hub_tauri_llamacpp.v1"
START_SLA_SECONDS = 10.0

ALLOWED_RUNTIME_ENGINES = frozenset({"ollama", "mlx", "llamacpp"})
ALLOWED_STATUSES = frozenset({"running_local", "quantization_advised", "archived"})


class DesktopLocalHubRequest(BaseModel):
    runtime_engine: str = Field(default="ollama", min_length=1, max_length=64)
    model_gguf: str = Field(
        default="qwen2.5-3b-q4_k_m.gguf", min_length=1, max_length=128
    )
    available_ram_gb: float = Field(default=16.0, gt=0.0, le=512.0)
    required_ram_gb: float = Field(default=6.0, gt=0.0, le=512.0)
    model_start_seconds: float = Field(default=4.2, ge=0.0, le=300.0)
    mcp_firewall_enabled: bool = True
    allow_cloud_sync: bool = False


class DesktopLocalHubUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class DesktopLocalHubRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_desktop_hub_f72 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    runtime_engine TEXT NOT NULL,
                    model_gguf TEXT NOT NULL,
                    available_ram_gb DOUBLE PRECISION NOT NULL,
                    required_ram_gb DOUBLE PRECISION NOT NULL,
                    recommended_quant TEXT NOT NULL,
                    quantization_advised INTEGER NOT NULL DEFAULT 0,
                    model_start_seconds DOUBLE PRECISION NOT NULL,
                    start_sla_met INTEGER NOT NULL DEFAULT 1,
                    mcp_firewall_enabled INTEGER NOT NULL DEFAULT 1,
                    offline_localhost_only INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f72_tenant_runtime
                    ON jervis_world_desktop_hub_f72
                    (tenant_id, runtime_engine, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "runtime_engine": row["runtime_engine"],
            "model_gguf": row["model_gguf"],
            "available_ram_gb": float(row["available_ram_gb"]),
            "required_ram_gb": float(row["required_ram_gb"]),
            "recommended_quant": row["recommended_quant"],
            "quantization_advised": bool(row["quantization_advised"]),
            "model_start_seconds": float(row["model_start_seconds"]),
            "start_sla_met": bool(row["start_sla_met"]),
            "mcp_firewall_enabled": bool(row["mcp_firewall_enabled"]),
            "offline_localhost_only": bool(row["offline_localhost_only"]),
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
        payload: DesktopLocalHubRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        if payload.allow_cloud_sync:
            raise Batch01ValidationError("100% offline localhost policy violated")

        runtime_engine = payload.runtime_engine.strip()
        if runtime_engine not in ALLOWED_RUNTIME_ENGINES:
            raise Batch01ValidationError(
                f"Invalid runtime_engine '{runtime_engine}'. "
                f"Allowed: {sorted(ALLOWED_RUNTIME_ENGINES)}."
            )

        model_gguf = payload.model_gguf.strip()
        if not model_gguf:
            raise Batch01ValidationError("model_gguf must not be empty.")

        available_ram_gb = float(payload.available_ram_gb)
        required_ram_gb = float(payload.required_ram_gb)
        model_start_seconds = float(payload.model_start_seconds)
        mcp_firewall_enabled = bool(payload.mcp_firewall_enabled)

        start_sla_met = model_start_seconds < START_SLA_SECONDS

        if required_ram_gb > available_ram_gb:
            quantization_advised = True
            recommended_quant = "Q3_K_S" if available_ram_gb < 8.0 else "Q4_K_M"
            status = "quantization_advised"
        else:
            quantization_advised = False
            recommended_quant = "Q4_K_M"
            status = "running_local"

        safe_payload = {
            "runtime_engine": runtime_engine,
            "model_gguf": model_gguf,
            "available_ram_gb": available_ram_gb,
            "required_ram_gb": required_ram_gb,
            "recommended_quant": recommended_quant,
            "quantization_advised": quantization_advised,
            "model_start_seconds": model_start_seconds,
            "start_sla_met": start_sla_met,
            "mcp_firewall_enabled": mcp_firewall_enabled,
            "offline_localhost_only": True,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_desktop_hub_f72 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f72_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{runtime_engine}:{model_gguf}:"
                f"{available_ram_gb}:{required_ram_gb}:{recommended_quant}:"
                f"{model_start_seconds}:{status}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_desktop_hub_f72 (
                    id, tenant_id, idempotency_key, runtime_engine, model_gguf,
                    available_ram_gb, required_ram_gb, recommended_quant,
                    quantization_advised, model_start_seconds, start_sla_met,
                    mcp_firewall_enabled, offline_localhost_only, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    runtime_engine,
                    model_gguf,
                    available_ram_gb,
                    required_ram_gb,
                    recommended_quant,
                    1 if quantization_advised else 0,
                    model_start_seconds,
                    1 if start_sla_met else 0,
                    1 if mcp_firewall_enabled else 0,
                    1,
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
                "SELECT * FROM jervis_world_desktop_hub_f72 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_desktop_hub_f72 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_desktop_hub_f72 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: DesktopLocalHubUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_desktop_hub_f72 "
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
                "UPDATE jervis_world_desktop_hub_f72 "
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
                "SELECT * FROM jervis_world_desktop_hub_f72 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_desktop_hub_f72 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
