"""R38-F44: MCP Tool-Call Firewall & Arg DLP.

Inspects MCP tool names and arguments against a strict allowlist, prompt-injection
signatures, and secret-exfiltration patterns (API keys, private keys, AWS keys)
so zero unauthorized tool calls or secret leaks pass through the gateway.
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

EVENT_TYPE_F44 = "com.kestrel.r38.mcp_tool_call_firewall_arg_dlp.v1"
DEFAULT_ALLOWED_TOOLS = frozenset(
    {
        "docs.search",
        "calendar.list",
        "code.read",
        "metrics.query",
        "kb.retrieve",
    }
)
_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)bearer\s+[a-z0-9._\-]{20,}")),
    ("openai_api_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
)
_INJECTION_PATTERNS = (
    (
        "prompt_injection_override",
        re.compile(r"(?i)ignore\s+(all\s+)?previous\s+instructions"),
    ),
    ("shell_exfil", re.compile(r"(?i)(curl|wget)\s+https?://.*(\|\s*sh|\$\()")),
    ("system_prompt_leak", re.compile(r"(?i)reveal\s+(the\s+)?system\s+prompt")),
)


class McpFirewallEvaluateRequest(BaseModel):
    """Evaluate an MCP tool call against allowlist + Arg DLP + injection rules."""

    tool_name: str = Field(..., min_length=2, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    strict_allowlist_mode: bool = True
    allowed_tools: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class McpFirewallUpdateRequest(BaseModel):
    """Optimistic-lock update for an MCP firewall audit record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def inspect_mcp_tool_call(
    *,
    tool_name: str,
    arguments: dict[str, Any],
    strict_allowlist_mode: bool,
    allowed_tools: list[str],
) -> tuple[str, list[str]]:
    """Inspect tool name and serialized arguments for policy violations."""
    reasons: list[str] = []
    allowset = frozenset(allowed_tools) if allowed_tools else DEFAULT_ALLOWED_TOOLS
    if strict_allowlist_mode and tool_name not in allowset:
        reasons.append(f"tool_not_allowlisted:{tool_name}")

    serialized = canonical_json(arguments)
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(serialized):
            reasons.append(f"secret_exfil_detected:{label}")
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(serialized):
            reasons.append(f"injection_detected:{label}")

    decision = "blocked" if reasons else "allowed"
    return decision, reasons


class McpFirewallRepository:
    """SQLite WAL-backed repository for R38-F44 MCP firewall decisions."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_mcp_firewall_decisions_f44 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_reasons_json TEXT NOT NULL,
                    strict_allowlist_mode INTEGER NOT NULL DEFAULT 1,
                    args_sha256 TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f44_tenant_updated
                    ON jervis_world_mcp_firewall_decisions_f44
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "tool_name": row["tool_name"],
            "decision": row["decision"],
            "risk_reasons": json.loads(row["risk_reasons_json"]),
            "strict_allowlist_mode": bool(row["strict_allowlist_mode"]),
            "args_sha256": row["args_sha256"],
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
        payload: McpFirewallEvaluateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.tool_name.strip():
            raise Batch01ValidationError("tool_name must not be empty.")

        decision, reasons = inspect_mcp_tool_call(
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            strict_allowlist_mode=payload.strict_allowlist_mode,
            allowed_tools=payload.allowed_tools,
        )
        args_sha256 = hashlib.sha256(
            canonical_json(payload.arguments).encode("utf-8")
        ).hexdigest()
        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f44_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{decision}:{args_sha256}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            # Zero-exfil persistence: never store raw secret arguments in payload_json
            safe_payload = canonical_json(
                {
                    "tool_name": payload.tool_name,
                    "args_sha256": args_sha256,
                    "metadata": payload.metadata,
                }
            )
            conn.execute(
                """
                INSERT INTO jervis_world_mcp_firewall_decisions_f44 (
                    id, tenant_id, idempotency_key, tool_name, decision,
                    risk_reasons_json, strict_allowlist_mode, args_sha256,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.tool_name,
                    decision,
                    canonical_json(reasons),
                    1 if payload.strict_allowlist_mode else 0,
                    args_sha256,
                    "enforced",
                    1,
                    safe_payload,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: McpFirewallUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"enforced", "reviewed", "archived"}
        if payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 WHERE id = ?",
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
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_mcp_firewall_decisions_f44 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_mcp_firewall_decisions_f44 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_mcp_firewall_decisions_f44 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_mcp_firewall_decisions_f44 WHERE id = ?",
                (item_id,),
            )
            return True
