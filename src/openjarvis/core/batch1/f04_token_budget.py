"""R38-F04: Per-Tenant Token Budget & Fallback Engine + Immutable Ledger."""

from __future__ import annotations

import hmac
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
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F04 = "com.kestrel.r38.per_tenant_token_budget_fallback_engine.v1"
ENTITY_F04 = "jervis_world_core_f04_state_f04"
LEDGER_F04 = "jervis_world_core_f04_ledger"

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F04} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    budget_tokens INTEGER NOT NULL,
    consumed_tokens INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_f04_tenant_updated
    ON {ENTITY_F04} (tenant_id, updated_at);

CREATE TABLE IF NOT EXISTS {LEDGER_F04} (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    budget_id TEXT NOT NULL,
    tokens_delta INTEGER NOT NULL,
    reason TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f04_ledger_tenant_budget
    ON {LEDGER_F04} (tenant_id, budget_id, created_at);
"""


class BudgetExceededError(Exception):
    """Raised when token consumption exceeds tenant budget (429)."""


class TokenBudgetCreateRequest(BaseModel):
    """Create a per-tenant token budget allocation."""

    model_config = ConfigDict(extra="forbid")

    budget_tokens: int = Field(ge=100, le=100_000_000)
    initial_consume_tokens: int = Field(default=0, ge=0)
    fallback_model: str = Field(default="qwen2.5:7b-instruct", min_length=1)


class TokenBudgetUpdateRequest(BaseModel):
    """Consume tokens or update status with optimistic locking."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    consume_tokens: int = Field(default=0, ge=0)
    status: Optional[Literal["ACTIVE", "EXHAUSTED", "DEGRADED", "PAUSED"]] = None
    reason: str = Field(default="inference_usage", min_length=1, max_length=128)


class TokenBudgetRepository:
    """SQLite WAL repository for token budgets with append-only usage ledger."""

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
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    @contextmanager
    def _write_transaction(self) -> Iterator[None]:
        # The budget row and its append-only ledger must share one transaction
        # across both reads and writes, even with separate API workers.
        with self._lock, self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            yield

    def total_ledger_consumed(self, tenant_id: str, budget_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                f"SELECT COALESCE(SUM(tokens_delta), 0) AS total "
                f"FROM {LEDGER_F04} WHERE tenant_id = ? AND budget_id = ?",
                (tenant_id, budget_id),
            ).fetchone()
            return int(row["total"]) if row is not None else 0

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: TokenBudgetCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        if payload.initial_consume_tokens > payload.budget_tokens:
            raise BudgetExceededError("Initial token consumption exceeds budget.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._write_transaction():
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            now = time.time()
            rec_id = f"f04_{uuid.uuid4().hex}"
            status = (
                "EXHAUSTED"
                if payload.initial_consume_tokens >= payload.budget_tokens
                else "ACTIVE"
            )
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload.budget_tokens}:"
                f"{payload.initial_consume_tokens}:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F04}
                    (id, tenant_id, idempotency_key, budget_tokens,
                     consumed_tokens, status, version, payload_json,
                     payload_hash, audit_checksum, degraded_fallback_used,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.budget_tokens,
                    payload.initial_consume_tokens,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    now,
                    now,
                ),
            )
            if payload.initial_consume_tokens > 0:
                entry_id = f"ldg_{uuid.uuid4().hex}"
                entry_hash = sha256_hex(
                    f"{entry_id}:{rec_id}:{payload.initial_consume_tokens}:init"
                )
                self._conn.execute(
                    f"""
                    INSERT INTO {LEDGER_F04}
                        (entry_id, tenant_id, budget_id, tokens_delta,
                         reason, audit_checksum, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        tenant_id,
                        rec_id,
                        payload.initial_consume_tokens,
                        "initial_allocation_usage",
                        entry_hash,
                        now,
                    ),
                )
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE tenant_id = ? "
                "AND status != 'DELETED' ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: TokenBudgetUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._write_transaction():
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None or str(existing["status"]) == "DELETED":
                return None
            if str(existing["tenant_id"]) != tenant_id:
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            budget = int(existing["budget_tokens"])
            consumed = int(existing["consumed_tokens"]) + payload.consume_tokens
            if consumed > budget:
                raise BudgetExceededError(
                    f"Token budget exceeded ({consumed} > {budget})."
                )
            next_status = payload.status or (
                "EXHAUSTED" if consumed >= budget else str(existing["status"])
            )
            next_ver = current_ver + 1
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{consumed}:{next_status}:{next_ver}"
            )
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F04}
                SET consumed_tokens = ?, status = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    consumed,
                    next_status,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            if payload.consume_tokens > 0:
                entry_id = f"ldg_{uuid.uuid4().hex}"
                entry_hash = sha256_hex(
                    f"{entry_id}:{item_id}:{payload.consume_tokens}:{payload.reason}"
                )
                self._conn.execute(
                    f"""
                    INSERT INTO {LEDGER_F04}
                        (entry_id, tenant_id, budget_id, tokens_delta,
                         reason, audit_checksum, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        tenant_id,
                        item_id,
                        payload.consume_tokens,
                        payload.reason,
                        entry_hash,
                        now,
                    ),
                )
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        """Soft-delete budget row while NEVER refunding or erasing ledger rows."""
        with self._write_transaction():
            existing = self._conn.execute(
                f"SELECT tenant_id, status FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None or str(existing["status"]) == "DELETED":
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            now = time.time()
            self._conn.execute(
                f"UPDATE {ENTITY_F04} SET status = 'DELETED', updated_at = ? "
                "WHERE id = ? AND tenant_id = ?",
                (now, item_id, tenant_id),
            )
            return True
