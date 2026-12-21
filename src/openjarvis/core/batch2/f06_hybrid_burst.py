"""R38-F06: Local vLLM/Ollama + Cloud Hybrid Burst (SQLite WAL + Circuit Breaker)."""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F06 = "com.kestrel.r38.local_vllm_ollama_cloud_hybrid_burst.v1"
ENTITY_F06 = "jervis_world_core_f06_state_f06"

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F06} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    workload_type TEXT NOT NULL,
    target_tier TEXT NOT NULL,
    provider_endpoint TEXT NOT NULL,
    queue_depth INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f06_tenant_updated
    ON {ENTITY_F06} (tenant_id, updated_at);
"""


class HybridBurstCreateRequest(BaseModel):
    """Dispatch a local-first inference job with optional cloud burst."""

    model_config = ConfigDict(extra="forbid")

    workload_type: Literal["chat", "embedding", "batch_eval", "reasoning"] = "chat"
    queue_depth: int = Field(default=0, ge=0, le=10000)
    max_queue_threshold: int = Field(default=16, ge=1, le=1000)
    allow_cloud_burst: bool = True
    estimated_tokens: int = Field(default=1024, ge=1, le=2_000_000)
    allow_offline_fallback: bool = True


class HybridBurstUpdateRequest(BaseModel):
    """Optimistic-lock update for a hybrid burst dispatch."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["LOCAL_DISPATCHED", "CLOUD_BURST", "COMPLETED", "DEGRADED"]
    target_tier: Optional[Literal["local-vllm", "local-ollama", "cloud-burst"]] = None


def _local_tier(payload: HybridBurstCreateRequest) -> str:
    return "local-ollama" if payload.workload_type == "embedding" else "local-vllm"


def _target_details(payload: HybridBurstCreateRequest, tier: str) -> tuple[str, float]:
    if tier == "cloud-burst":
        return (
            "https://gateway.openjarvis.internal/v1/cloud-burst",
            round((payload.estimated_tokens / 1000.0) * 0.003, 6),
        )
    if tier == "local-ollama":
        model = (
            "nomic-embed-text"
            if payload.workload_type == "embedding"
            else "qwen2.5:7b-instruct"
        )
        return f"ollama://localhost:11434/{model}", 0.0
    return "vllm://localhost:8000/llama-3.1-8b-instruct", 0.0


def select_burst_tier(
    payload: HybridBurstCreateRequest,
    *,
    degraded: bool,
) -> tuple[str, str, float, str]:
    """Select local vLLM/Ollama or cloud burst tier deterministically."""
    needs_burst = (
        payload.queue_depth > payload.max_queue_threshold
        or payload.workload_type == "reasoning"
    )
    if degraded:
        tier, status = "local-ollama", "DEGRADED"
    elif needs_burst and payload.allow_cloud_burst:
        tier, status = "cloud-burst", "CLOUD_BURST"
    else:
        tier, status = _local_tier(payload), "LOCAL_DISPATCHED"
    endpoint, cost = _target_details(payload, tier)
    return tier, endpoint, cost, status


def _updated_tier(
    original: HybridBurstCreateRequest,
    update: HybridBurstUpdateRequest,
    current: str,
) -> str:
    if update.status == "DEGRADED":
        if not original.allow_offline_fallback:
            raise Batch01ValidationError(
                "Offline fallback is disabled for this dispatch."
            )
        if update.target_tier not in (None, "local-ollama"):
            raise Batch01ValidationError(
                "Degraded dispatches require the local fallback."
            )
        tier = "local-ollama"
    elif update.status == "CLOUD_BURST":
        if update.target_tier not in (None, "cloud-burst"):
            raise Batch01ValidationError("Cloud burst status requires the cloud tier.")
        tier = "cloud-burst"
    elif update.status == "LOCAL_DISPATCHED":
        if update.target_tier == "cloud-burst":
            raise Batch01ValidationError("Local dispatch status requires a local tier.")
        tier = update.target_tier or (
            _local_tier(original) if current == "cloud-burst" else current
        )
    else:
        tier = update.target_tier or current
    if tier == "cloud-burst" and not original.allow_cloud_burst:
        raise Batch01ValidationError("Cloud burst is disabled for this dispatch.")
    return tier


class HybridBurstRepository:
    """Thread-safe SQLite WAL repository for R38-F06 hybrid burst dispatches."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self.breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
        )
        self._degraded_tenants: set[str] = set()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._lock:
            return tenant_id in self._degraded_tenants or self.breaker.is_open(
                tenant_id
            )

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: HybridBurstCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            degraded = self.is_tenant_degraded(tenant_id)
            if degraded and not payload.allow_offline_fallback:
                raise Batch01ValidationError(
                    "OWN04_PROVIDER_UNAVAILABLE: offline fallback disabled."
                )
            tier, endpoint, cost, status = select_burst_tier(payload, degraded=degraded)
            now = time.time()
            rec_id = f"f06_{uuid.uuid4().hex}"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{tier}:{endpoint}:{payload_hash}:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F06}
                    (id, tenant_id, idempotency_key, workload_type,
                     target_tier, provider_endpoint, queue_depth,
                     estimated_cost_usd, status, version, payload_json,
                     payload_hash, audit_checksum, degraded_fallback_used,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.workload_type,
                    tier,
                    endpoint,
                    payload.queue_depth,
                    cost,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: HybridBurstUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            original = HybridBurstCreateRequest.model_validate(
                json.loads(existing["payload_json"])
            )
            tier = _updated_tier(original, payload, str(existing["target_tier"]))
            endpoint, cost = _target_details(original, tier)
            used_fallback = int(
                bool(existing["degraded_fallback_used"]) or payload.status == "DEGRADED"
            )
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{tier}:{endpoint}:{cost}:{next_ver}"
            )
            cursor = self._conn.execute(
                f"""
                UPDATE {ENTITY_F06}
                SET status = ?, target_tier = ?, provider_endpoint = ?,
                    estimated_cost_usd = ?, degraded_fallback_used = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
                    tier,
                    endpoint,
                    cost,
                    used_fallback,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            if cursor.rowcount != 1:
                self._conn.rollback()
                raise Batch01ConflictError("Dispatch changed during the update.")
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F06} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F06} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F06} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
