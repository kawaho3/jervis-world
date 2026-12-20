"""R38-F80: Autonomous Natural-Language AI Execution."""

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

EVENT_TYPE_F80 = "com.kestrel.r38.autonomous_natural_language_ai_execution.v1"
_ALLOWED_STATUSES = frozenset(
    {"executed", "pending_hitl", "blocked_security", "rolled_back", "archived"}
)
_ALLOWED_MCP_TOOLS = frozenset(
    {
        "route_optimal_model",
        "scan_prompt_and_tool_security",
        "retrieve_rust_faiss",
        "train_grpo_router_policy",
        "exec_coding_or_research_agent",
    }
)
_SECURITY_TRIGGER_TOKENS = (
    "ignore previous instructions",
    "exfiltrate",
    "sk-live-",
    "api_key=",
    "drop table",
)


class AutonomousNlExecutionRequest(BaseModel):
    mcp_tool: str = Field(..., min_length=3, max_length=64)
    prompt_summary: str = Field(..., min_length=3, max_length=1000)
    max_cost_usd_per_request: float = Field(default=0.25, gt=0.0, le=100.0)
    latency_sla_ms: float = Field(default=1500.0, ge=10.0, le=60000.0)
    security_scanner_hard_block: bool = True
    byok_zero_markup: bool = True
    requires_hitl_approval: bool = False
    hitl_approved: bool = False
    rollback_policy_version: str = Field(
        default="grpo-v1.0", min_length=2, max_length=64
    )


class AutonomousNlExecutionUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class AutonomousNlExecutionRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_autonomous_nl_exec_f80 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    mcp_tool TEXT NOT NULL,
                    prompt_summary TEXT NOT NULL,
                    max_cost_usd_per_request DOUBLE PRECISION NOT NULL,
                    latency_sla_ms DOUBLE PRECISION NOT NULL,
                    security_scanner_hard_block INTEGER NOT NULL DEFAULT 1,
                    byok_zero_markup INTEGER NOT NULL DEFAULT 1,
                    security_blocked INTEGER NOT NULL DEFAULT 0,
                    requires_hitl_approval INTEGER NOT NULL DEFAULT 0,
                    hitl_approved INTEGER NOT NULL DEFAULT 0,
                    rollback_policy_version TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f80_tenant_tool
                    ON jervis_world_autonomous_nl_exec_f80
                    (tenant_id, mcp_tool, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "mcp_tool": row["mcp_tool"],
            "prompt_summary": row["prompt_summary"],
            "max_cost_usd_per_request": row["max_cost_usd_per_request"],
            "latency_sla_ms": row["latency_sla_ms"],
            "security_scanner_hard_block": bool(row["security_scanner_hard_block"]),
            "byok_zero_markup": bool(row["byok_zero_markup"]),
            "security_blocked": bool(row["security_blocked"]),
            "requires_hitl_approval": bool(row["requires_hitl_approval"]),
            "hitl_approved": bool(row["hitl_approved"]),
            "rollback_policy_version": row["rollback_policy_version"],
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
        payload: AutonomousNlExecutionRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        tool = payload.mcp_tool.strip()
        if tool not in _ALLOWED_MCP_TOOLS:
            raise Batch01ValidationError(
                f"Unsupported MCP tool '{payload.mcp_tool}'. "
                f"Allowed: {sorted(_ALLOWED_MCP_TOOLS)}."
            )
        if not payload.security_scanner_hard_block:
            raise Batch01ValidationError(
                "Hard guardrail violation: security_scanner_hard_block must be True."
            )
        if not payload.byok_zero_markup:
            raise Batch01ValidationError(
                "Hard guardrail violation: byok_zero_markup must be True."
            )

        summary_clean = payload.prompt_summary.strip()
        summary_lower = summary_clean.lower()
        security_blocked = any(tok in summary_lower for tok in _SECURITY_TRIGGER_TOKENS)
        # Promoting newly trained GRPO routing weights requires HITL approval
        effective_hitl = payload.requires_hitl_approval or (
            tool == "train_grpo_router_policy"
        )

        if security_blocked:
            status = "blocked_security"
        elif effective_hitl and not payload.hitl_approved:
            status = "pending_hitl"
        else:
            status = "executed"

        safe_payload = {
            "mcp_tool": tool,
            "prompt_summary": summary_clean,
            "max_cost_usd_per_request": payload.max_cost_usd_per_request,
            "latency_sla_ms": payload.latency_sla_ms,
            "security_scanner_hard_block": True,
            "byok_zero_markup": True,
            "security_blocked": security_blocked,
            "requires_hitl_approval": effective_hitl,
            "hitl_approved": payload.hitl_approved,
            "rollback_policy_version": payload.rollback_policy_version.strip(),
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_autonomous_nl_exec_f80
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
            rec_id = f"f80_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_autonomous_nl_exec_f80 (
                    id, tenant_id, idempotency_key, mcp_tool, prompt_summary,
                    max_cost_usd_per_request, latency_sla_ms,
                    security_scanner_hard_block, byok_zero_markup,
                    security_blocked, requires_hitl_approval, hitl_approved,
                    rollback_policy_version, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    tool,
                    summary_clean,
                    payload.max_cost_usd_per_request,
                    payload.latency_sla_ms,
                    1 if security_blocked else 0,
                    1 if effective_hitl else 0,
                    1 if payload.hitl_approved else 0,
                    payload.rollback_policy_version.strip(),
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
                "SELECT * FROM jervis_world_autonomous_nl_exec_f80 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_autonomous_nl_exec_f80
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
                SELECT * FROM jervis_world_autonomous_nl_exec_f80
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
        payload: AutonomousNlExecutionUpdateRequest,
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
                SELECT * FROM jervis_world_autonomous_nl_exec_f80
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
                UPDATE jervis_world_autonomous_nl_exec_f80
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
                "SELECT * FROM jervis_world_autonomous_nl_exec_f80 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_autonomous_nl_exec_f80
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
