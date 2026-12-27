"""R38-F68: Fine-Tuning Dataset Curator From Logs."""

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

EVENT_TYPE_F68 = "com.kestrel.r38.fine_tuning_dataset_curator_from_logs.v1"

ALLOWED_STATUSES = frozenset({"curated", "exported", "archived"})
REDACTED_PII = "[REDACTED_PII]"

_PII_PATTERNS = (
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
)


def _scrub_pii(text: str) -> tuple[str, int]:
    scrubbed = text
    total = 0
    for pattern in _PII_PATTERNS:
        scrubbed, count = pattern.subn(REDACTED_PII, scrubbed)
        total += count
    return scrubbed, total


class TraceLogItem(BaseModel):
    prompt: str
    completion: str
    feedback_score: float = Field(..., ge=0.0, le=1.0)


class SftCurateRequest(BaseModel):
    dataset_name: str = Field(..., min_length=1, max_length=128)
    traces: list[TraceLogItem] = Field(..., min_length=1, max_length=500)
    min_feedback_score: float = Field(default=0.8, ge=0.0, le=1.0)
    bypass_pii_scrub: bool = False


class SftCurateUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SftDatasetCuratorRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_sft_curator_f68 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    dataset_name TEXT NOT NULL,
                    source_trace_count INTEGER NOT NULL,
                    filtered_trace_count INTEGER NOT NULL,
                    deduped_row_count INTEGER NOT NULL,
                    pii_scrubbed_count INTEGER NOT NULL,
                    min_feedback_score DOUBLE PRECISION NOT NULL,
                    speedup_factor DOUBLE PRECISION NOT NULL,
                    sft_jsonl TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f68_tenant_dataset
                    ON jervis_world_sft_curator_f68
                    (tenant_id, dataset_name, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "dataset_name": row["dataset_name"],
            "source_trace_count": int(row["source_trace_count"]),
            "filtered_trace_count": int(row["filtered_trace_count"]),
            "deduped_row_count": int(row["deduped_row_count"]),
            "pii_scrubbed_count": int(row["pii_scrubbed_count"]),
            "min_feedback_score": float(row["min_feedback_score"]),
            "speedup_factor": float(row["speedup_factor"]),
            "sft_jsonl": row["sft_jsonl"],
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
        payload: SftCurateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        dataset_name = payload.dataset_name.strip()
        if not dataset_name:
            raise Batch01ValidationError("dataset_name must not be empty.")

        if payload.bypass_pii_scrub:
            raise Batch01ValidationError("Mandatory F45 PII scrub cannot be bypassed")

        min_score = float(payload.min_feedback_score)
        source_trace_count = len(payload.traces)
        filtered = [t for t in payload.traces if t.feedback_score >= min_score]
        filtered_trace_count = len(filtered)

        pii_scrubbed_count = 0
        seen_hashes: set[str] = set()
        jsonl_lines: list[str] = []
        for trace in filtered:
            clean_prompt, p_count = _scrub_pii(trace.prompt)
            clean_completion, c_count = _scrub_pii(trace.completion)
            pii_scrubbed_count += p_count + c_count
            dedup_key = hashlib.sha256(
                json.dumps([clean_prompt, clean_completion]).encode("utf-8")
            ).hexdigest()
            if dedup_key in seen_hashes:
                continue
            seen_hashes.add(dedup_key)
            row_obj = {
                "messages": [
                    {"role": "user", "content": clean_prompt},
                    {"role": "assistant", "content": clean_completion},
                ]
            }
            jsonl_lines.append(json.dumps(row_obj))

        deduped_row_count = len(jsonl_lines)
        sft_jsonl = "\n".join(jsonl_lines)
        speedup_factor = round(max(10.0, source_trace_count * 2.5), 2)
        status = "curated"

        traces_digest = hashlib.sha256(
            canonical_json([t.model_dump() for t in payload.traces]).encode("utf-8")
        ).hexdigest()
        safe_payload = {
            "dataset_name": dataset_name,
            "source_trace_count": source_trace_count,
            "filtered_trace_count": filtered_trace_count,
            "deduped_row_count": deduped_row_count,
            "pii_scrubbed_count": pii_scrubbed_count,
            "min_feedback_score": min_score,
            "speedup_factor": speedup_factor,
            "traces_digest": traces_digest,
            "sft_jsonl": sft_jsonl,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_sft_curator_f68 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f68_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{dataset_name}:{source_trace_count}:"
                f"{filtered_trace_count}:{deduped_row_count}:"
                f"{pii_scrubbed_count}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            is_degraded = (
                self.circuit_breaker.is_open(tenant_id)
                or tenant_id in self._degraded_tenants
            )
            degraded = 1 if is_degraded else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_sft_curator_f68 (
                    id, tenant_id, idempotency_key, dataset_name,
                    source_trace_count, filtered_trace_count,
                    deduped_row_count, pii_scrubbed_count,
                    min_feedback_score, speedup_factor, sft_jsonl,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    dataset_name,
                    source_trace_count,
                    filtered_trace_count,
                    deduped_row_count,
                    pii_scrubbed_count,
                    min_score,
                    speedup_factor,
                    sft_jsonl,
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
                "SELECT * FROM jervis_world_sft_curator_f68 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, record_id: str, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_sft_curator_f68 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_sft_curator_f68 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        record_id: str,
        tenant_id: str,
        payload: SftCurateUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_sft_curator_f68 "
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
                "UPDATE jervis_world_sft_curator_f68 "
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
                "SELECT * FROM jervis_world_sft_curator_f68 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, record_id: str, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_sft_curator_f68 "
                "WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            )
            return cursor.rowcount > 0
