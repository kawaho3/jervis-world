"""R38-F07: OpenAI-Compatible Proxy & OTel Tracing (SQLite WAL + Circuit Breaker)."""

from __future__ import annotations

import hmac
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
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

EVENT_TYPE_F07 = "com.kestrel.r38.openai_compatible_proxy_otel_tracing.v1"
ENTITY_F07 = "jervis_world_core_f07_state_f07"

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F07} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    model TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    trace_flags TEXT NOT NULL DEFAULT '01',
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f07_tenant_updated
    ON {ENTITY_F07} (tenant_id, updated_at);
"""


class OpenAIProxyCreateRequest(BaseModel):
    """Input payload for OpenAI-compatible chat completion proxy request."""

    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1, max_length=128)
    messages: list[dict[str, str]] = Field(min_length=1)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=512, ge=1, le=32768)
    traceparent: str | None = Field(default=None, max_length=128)
    allow_offline_fallback: bool = True


class OpenAIProxyUpdateRequest(BaseModel):
    """Optimistic-lock update payload for a persisted proxy record."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["COMPLETED", "DEGRADED", "ARCHIVED"]


def parse_or_generate_trace_context(
    traceparent: str | None,
    *,
    seed: str,
) -> tuple[str, str, str]:
    """Parse W3C traceparent or derive deterministic trace_id and span_id.

    Returns ``(trace_id, span_id, formatted_traceparent)``.
    """
    if traceparent is not None and traceparent.strip():
        candidate = traceparent.strip().lower()
        match = _TRACEPARENT_RE.match(candidate)
        if not match:
            raise Batch01ValidationError(
                "INVALID_TRACEPARENT: expected W3C format "
                "'00-<32-hex>-<16-hex>-<2-hex>'."
            )
        trace_id, parent_span_id, flags = match.groups()
        if trace_id == "0" * 32 or parent_span_id == "0" * 16:
            raise Batch01ValidationError(
                "INVALID_TRACEPARENT: trace_id and parent span_id must be non-zero."
            )
        span_id = sha256_hex(f"span:{trace_id}:{parent_span_id}:{seed}")[:16]
        if span_id == "0" * 16:
            span_id = "0000000000000001"
        # Version 00 defines only the sampled bit; reserved bits are zeroed.
        sampled = int(flags, 16) & 1
        return trace_id, span_id, f"00-{trace_id}-{span_id}-{sampled:02x}"

    trace_id = sha256_hex(f"trace:{seed}")[:32]
    if trace_id == "0" * 32:
        trace_id = "0" * 31 + "1"
    span_id = sha256_hex(f"span:{trace_id}:{seed}")[:16]
    if span_id == "0" * 16:
        span_id = "0000000000000001"
    return trace_id, span_id, f"00-{trace_id}-{span_id}-01"


def _estimate_completion_metrics(
    messages: list[dict[str, str]],
    *,
    max_tokens: int,
    degraded: bool,
) -> tuple[int, int, float]:
    """Compute deterministic prompt/completion token counts and latency."""
    joined = " ".join(str(m.get("content", "")) for m in messages).strip()
    words = len(joined.split()) if joined else 0
    prompt_tokens = max(1, words)
    completion_tokens = min(max_tokens, max(8, words // 2 + 12))
    base_latency = 42.0 if not degraded else 18.5
    latency_ms = round(base_latency + prompt_tokens * 0.35, 2)
    return prompt_tokens, completion_tokens, latency_ms


def build_openai_completion_response(record: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic OpenAI-compatible chat completion envelope."""
    trace_id = str(record["trace_id"])
    span_id = str(record["span_id"])
    trace_flags = str(record["trace_flags"])
    prompt_tokens = int(record["prompt_tokens"])
    completion_tokens = int(record["completion_tokens"])
    degraded = bool(record["degraded_fallback_used"])
    mode = "offline-fallback" if degraded else "proxy"
    content = (
        f"[{mode}] model={record['model']} "
        f"trace_id={trace_id} span_id={span_id} "
        f"status={record['status']}"
    )
    return {
        "id": f"chatcmpl-{record['id']}",
        "object": "chat.completion",
        "created": int(record["created_at"]),
        "model": str(record["model"]),
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
        "traceparent": f"00-{trace_id}-{span_id}-{trace_flags}",
        "otel": {
            "trace_id": trace_id,
            "span_id": span_id,
            "latency_ms": float(record["latency_ms"]),
            "degraded_fallback_used": degraded,
        },
    }


class OpenAIProxyRepository:
    """Thread-safe SQLite WAL repository for R38-F07 proxy executions."""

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

        # Existing local rows emitted -01, so preserve that default on upgrade.
        with self._write_transaction():
            columns = self._conn.execute(f"PRAGMA table_info({ENTITY_F07})")
            if not any(row["name"] == "trace_flags" for row in columns):
                self._conn.execute(
                    f"ALTER TABLE {ENTITY_F07} "
                    "ADD COLUMN trace_flags TEXT NOT NULL DEFAULT '01'"
                )

    @contextmanager
    def _write_transaction(self) -> Iterator[None]:
        with self._lock, self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            yield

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
        payload: OpenAIProxyCreateRequest,
        header_traceparent: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)
        incoming_tp = payload.traceparent or header_traceparent

        with self._write_transaction():
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            trace_id, span_id, outgoing_tp = parse_or_generate_trace_context(
                incoming_tp,
                seed=f"{tenant_id}:{idempotency_key}:{payload_hash}",
            )
            trace_flags = outgoing_tp.rsplit("-", 1)[-1]
            degraded = self.is_tenant_degraded(tenant_id)
            if degraded and not payload.allow_offline_fallback:
                raise Batch01ValidationError(
                    "OWN04_PROVIDER_UNAVAILABLE: offline fallback disabled."
                )

            prompt_tokens, completion_tokens, latency_ms = _estimate_completion_metrics(
                payload.messages,
                max_tokens=payload.max_tokens,
                degraded=degraded,
            )
            model = "local-ollama/qwen2.5:7b-instruct" if degraded else payload.model
            now = time.time()
            rec_id = f"f07_{uuid.uuid4().hex}"
            status = "DEGRADED" if degraded else "COMPLETED"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload_hash}:{model}:{trace_id}:{span_id}:{trace_flags}:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F07}
                    (id, tenant_id, idempotency_key, model, trace_id, span_id,
                     trace_flags, prompt_tokens, completion_tokens, latency_ms, status,
                     version, payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    model,
                    trace_id,
                    span_id,
                    trace_flags,
                    prompt_tokens,
                    completion_tokens,
                    latency_ms,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: OpenAIProxyUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{next_ver}"
            )
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F07}
                SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F07} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F07} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F07} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
