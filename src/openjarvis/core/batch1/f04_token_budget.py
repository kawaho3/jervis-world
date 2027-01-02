"""R38-F04: Per-Tenant Token Budget & Fallback Engine + Immutable Ledger."""

from __future__ import annotations

import hmac
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    canonical_json,
)
from openjarvis.core.platform_auth import sha256_hex
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    Transaction,
    database_for,
)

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

CREATE TABLE IF NOT EXISTS jw_f04_holds (
    tenant_id TEXT NOT NULL,
    budget_id TEXT NOT NULL REFERENCES jervis_world_core_f04_state_f04(id),
    request_key TEXT NOT NULL,
    reserved INTEGER NOT NULL CHECK (reserved > 0),
    measured INTEGER CHECK (measured >= 0 AND measured <= reserved),
    created_at DOUBLE PRECISION NOT NULL,
    settled_at DOUBLE PRECISION,
    PRIMARY KEY (tenant_id, budget_id, request_key)
);
CREATE INDEX IF NOT EXISTS idx_f04_pending_by_budget
    ON jw_f04_holds (tenant_id, budget_id, created_at, request_key)
    WHERE measured IS NULL;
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


class ReservationRequest(BaseModel):
    """The caller supplies a maximum before dispatch and actual usage at settlement."""

    model_config = ConfigDict(extra="forbid", strict=True)
    tokens: int = Field(ge=0, le=100_000_000)


def _pending(conn: Transaction, tenant: str, budget: str) -> int:
    row = conn.execute(
        "SELECT COALESCE(SUM(reserved), 0) AS total FROM jw_f04_holds "
        "WHERE tenant_id=? AND budget_id=? AND measured IS NULL",
        (tenant, budget),
    ).fetchone()
    return int(row["total"])


class TokenBudgetRepository:
    """Transactional repository for token budgets with append-only usage ledger."""

    def __init__(self, db_path: RepositoryDatabase | Path | str | None = None) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        with self._db.transaction("platform:schema") as conn:
            conn.executescript(_SCHEMA_SQL)

    def total_ledger_consumed(self, tenant_id: str, budget_id: str) -> int:
        with self._db.transaction() as conn:
            row = conn.execute(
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

        with self._db.transaction(f"f04:{tenant_id}") as conn:
            existing = conn.execute(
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
            conn.execute(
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
                conn.execute(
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
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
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
        with self._db.transaction(f"f04:{tenant_id}") as conn:
            existing = conn.execute(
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
            if existing["status"] == "PAUSED" and payload.consume_tokens:
                raise Batch01ConflictError("Budget paused")
            if consumed + _pending(conn, tenant_id, item_id) > budget:
                raise BudgetExceededError(
                    f"Token budget exceeded ({consumed} > {budget})."
                )
            next_status = (
                "EXHAUSTED"
                if consumed >= budget
                else (payload.status or str(existing["status"]))
            )
            next_ver = current_ver + 1
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{consumed}:{next_status}:{next_ver}"
            )
            conn.execute(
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
                conn.execute(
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
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        """Soft-delete budget row while NEVER refunding or erasing ledger rows."""
        with self._db.transaction(f"f04:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT tenant_id, status FROM {ENTITY_F04} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None or str(existing["status"]) == "DELETED":
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            if _pending(conn, tenant_id, item_id):
                raise Batch01ConflictError(
                    "Settle outstanding reservations before deletion"
                )
            now = time.time()
            conn.execute(
                f"UPDATE {ENTITY_F04} SET status = 'DELETED', updated_at = ? "
                "WHERE id = ? AND tenant_id = ?",
                (now, item_id, tenant_id),
            )
            return True

    def pending_reservations(
        self,
        *,
        tenant_id: str,
        item_id: str,
        limit: int = 50,
        after: str | None = None,
    ) -> dict[str, Any]:
        """List unsettled work without releasing possibly billable capacity.

        An existing key remains a valid cursor after settlement. Each page
        and its balance use the same snapshot. A new pass starts from the
        beginning to account for holds opened during a reconciliation.
        """
        if not 1 <= limit <= 200:
            raise Batch01ValidationError("Invalid page size")
        scope = (tenant_id, item_id)
        with self._db.transaction() as conn:
            budget = conn.execute(
                f"SELECT budget_tokens,consumed_tokens,status FROM {ENTITY_F04} "
                "WHERE tenant_id=? AND id=? AND status <> 'DELETED'",
                scope,
            ).fetchone()
            if budget is None:
                raise LookupError("Unknown budget")
            suffix = ""
            parameters: list[Any] = list(scope)
            if after is not None:
                if not 1 <= len(after) <= 256:
                    raise Batch01ValidationError("Invalid reservation cursor")
                cursor = conn.execute(
                    "SELECT created_at FROM jw_f04_holds WHERE tenant_id=? "
                    "AND budget_id=? AND request_key=?",
                    (*scope, after),
                ).fetchone()
                if cursor is None:
                    raise Batch01ValidationError("Invalid reservation cursor")
                suffix = " AND (created_at,request_key) > (?,?)"
                parameters.extend((cursor["created_at"], after))
            rows = conn.execute(
                "SELECT request_key,reserved,created_at FROM jw_f04_holds "
                "WHERE tenant_id=? AND budget_id=? AND measured IS NULL"
                + suffix
                + " ORDER BY created_at,request_key LIMIT ?",
                (*parameters, limit + 1),
            ).fetchall()
            held = _pending(conn, tenant_id, item_id)
            return {
                "budget_id": item_id,
                "status": budget["status"],
                "consumed_tokens": budget["consumed_tokens"],
                "held_tokens": held,
                "unreserved_tokens": (
                    budget["budget_tokens"] - budget["consumed_tokens"] - held
                ),
                "items": [dict(row) for row in rows[:limit]],
                "next_after": rows[limit - 1]["request_key"]
                if len(rows) > limit
                else None,
            }

    def reservation(
        self, *, tenant_id: str, item_id: str, key: str, tokens: int, settle: bool
    ) -> dict[str, Any]:
        """Hold capacity across dispatch. Settle once, with zero for cancellation."""
        if (
            not 1 <= len(key.strip()) <= 256
            or tokens < 0
            or (not settle and not tokens)
        ):
            raise Batch01ValidationError("Invalid reservation key or token count")
        params = (tenant_id, item_id, key)
        with self._db.transaction(f"f04:{tenant_id}") as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F04} WHERE tenant_id=? AND id=?", params[:2]
            ).fetchone()
            if row is None or row["status"] == "DELETED":
                raise LookupError("Unknown budget")
            prior = conn.execute(
                "SELECT * FROM jw_f04_holds WHERE tenant_id=? "
                "AND budget_id=? AND request_key=?",
                params,
            ).fetchone()
            now = time.time()
            if not settle:
                if prior is not None:
                    if prior["reserved"] != tokens:
                        raise Batch01ConflictError("Reservation key reused")
                    return dict(prior)
                if row["status"] not in ("ACTIVE", "DEGRADED"):
                    raise Batch01ConflictError("Inactive budget")
                if (
                    tokens + row["consumed_tokens"] + _pending(conn, tenant_id, item_id)
                    > row["budget_tokens"]
                ):
                    raise BudgetExceededError("Insufficient unreserved capacity")
                conn.execute(
                    "INSERT INTO jw_f04_holds "
                    "(tenant_id,budget_id,request_key,reserved,created_at) "
                    "VALUES (?,?,?,?,?)",
                    (*params, tokens, now),
                )
            else:
                if prior is None:
                    raise LookupError("Unknown reservation")
                if prior["measured"] is not None:
                    if prior["measured"] != tokens:
                        raise Batch01ConflictError("Usage already settled")
                    return dict(prior)
                if tokens > prior["reserved"]:
                    raise BudgetExceededError("Usage exceeds reservation")
                consumed = row["consumed_tokens"] + tokens
                status = (
                    "EXHAUSTED" if consumed == row["budget_tokens"] else row["status"]
                )
                version = row["version"] + 1
                digest = sha256_hex(
                    canonical_json(
                        [row["audit_checksum"], key, tokens, status, version]
                    )
                )
                conn.execute(
                    "UPDATE jw_f04_holds SET measured=?,settled_at=? "
                    "WHERE tenant_id=? "
                    "AND budget_id=? AND request_key=?",
                    (tokens, now, *params),
                )
                conn.execute(
                    f"UPDATE {ENTITY_F04} SET consumed_tokens=?, version=?, status=?, "
                    "audit_checksum=?,updated_at=? WHERE tenant_id=? AND id=?",
                    (consumed, version, status, digest, now, tenant_id, item_id),
                )
                if tokens:
                    conn.execute(
                        f"INSERT INTO {LEDGER_F04} (entry_id,tenant_id,budget_id,"
                        "tokens_delta,reason,audit_checksum,created_at) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (
                            uuid.uuid4().hex,
                            tenant_id,
                            item_id,
                            tokens,
                            "settlement",
                            digest,
                            now,
                        ),
                    )
            result = conn.execute(
                "SELECT * FROM jw_f04_holds WHERE tenant_id=? "
                "AND budget_id=? AND request_key=?",
                params,
            ).fetchone()
            return dict(result)
