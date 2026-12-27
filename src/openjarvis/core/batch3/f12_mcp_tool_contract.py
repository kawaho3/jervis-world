"""R38-F12: Typed MCP Server & Tool-Schema Contract (SQLite WAL + HITL)."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path

EVENT_TYPE_F12 = "com.kestrel.r38.typed_mcp_server_tool_schema_contract.v1"
ENTITY_F12 = "jervis_world_mcp_tool_invocations_f12"

ApprovalState = Literal["PENDING_APPROVAL", "APPROVED", "REJECTED", "EXECUTED"]
RiskLevel = Literal["low", "medium", "high", "critical"]

_VALID_SCHEMA_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object"}
)
_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "PENDING_APPROVAL": frozenset({"APPROVED", "REJECTED"}),
    "APPROVED": frozenset({"EXECUTED"}),
    "REJECTED": frozenset(),
    "EXECUTED": frozenset(),
}

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F12} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    capability_token_hash TEXT NOT NULL,
    approval_state TEXT NOT NULL,
    requires_human_approval INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f12_tenant_updated
    ON {ENTITY_F12} (tenant_id, updated_at);
"""


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_and_validate_capability_token(token: str) -> str:
    """Validate capability token format and return its SHA-256 hex digest."""
    if not isinstance(token, str):
        raise Batch01ValidationError("capability_token must be a string.")
    cleaned = token.strip()
    if len(cleaned) < 16:
        raise Batch01ValidationError(
            "capability_token must be at least 16 characters long."
        )
    if not (cleaned.startswith("cap_") or cleaned.startswith("r22_")):
        raise Batch01ValidationError(
            "capability_token must start with 'cap_' or 'r22_'."
        )
    return _sha256_hex(cleaned)


def _check_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def validate_tool_arguments(
    parameter_schema: dict[str, Any],
    arguments: dict[str, Any],
) -> None:
    """Validate MCP tool arguments against a strict JSON-Schema subset."""
    if not isinstance(parameter_schema, dict):
        raise Batch01ValidationError("parameter_schema must be a JSON object.")
    if not isinstance(arguments, dict):
        raise Batch01ValidationError("arguments must be a JSON object.")

    required = parameter_schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(k, str) for k in required):
        raise Batch01ValidationError(
            "parameter_schema.required must be a list of strings."
        )
    properties = parameter_schema.get("properties", {})
    if not isinstance(properties, dict):
        raise Batch01ValidationError("parameter_schema.properties must be an object.")

    missing = [key for key in required if key not in arguments]
    if missing:
        raise Batch01ValidationError(
            f"Missing required argument(s): {', '.join(missing)}."
        )

    for prop_name, spec in properties.items():
        if not isinstance(spec, dict):
            raise Batch01ValidationError(
                f"Schema spec for '{prop_name}' must be an object."
            )
        expected_type = spec.get("type")
        if expected_type is not None and expected_type not in _VALID_SCHEMA_TYPES:
            raise Batch01ValidationError(
                f"Unsupported schema type '{expected_type}' for '{prop_name}'."
            )
        if prop_name not in arguments:
            continue
        value = arguments[prop_name]
        if expected_type is not None and not _check_json_type(value, expected_type):
            raise Batch01ValidationError(
                f"Argument '{prop_name}' must have type '{expected_type}'."
            )
        if "enum" in spec:
            allowed_values = spec["enum"]
            if not isinstance(allowed_values, list):
                raise Batch01ValidationError(
                    f"Schema enum for '{prop_name}' must be a list."
                )
            if value not in allowed_values:
                raise Batch01ValidationError(
                    f"Argument '{prop_name}' must be one of {allowed_values}."
                )
        if "minLength" in spec and isinstance(value, str):
            min_len = spec["minLength"]
            if not isinstance(min_len, int) or isinstance(min_len, bool):
                raise Batch01ValidationError(
                    f"Schema minLength for '{prop_name}' must be an integer."
                )
            if len(value) < min_len:
                raise Batch01ValidationError(
                    f"Argument '{prop_name}' length must be >= {min_len}."
                )
        if (
            "minimum" in spec
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            minimum = spec["minimum"]
            if value < minimum:
                raise Batch01ValidationError(
                    f"Argument '{prop_name}' must be >= {minimum}."
                )
        if (
            "maximum" in spec
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            maximum = spec["maximum"]
            if value > maximum:
                raise Batch01ValidationError(
                    f"Argument '{prop_name}' must be <= {maximum}."
                )


class McpToolCreateRequest(BaseModel):
    """Typed MCP tool invocation contract request."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    schema_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    capability_token: str = Field(min_length=1)
    parameter_schema: dict[str, Any]
    arguments: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel = "low"
    requires_human_approval: bool = False
    allow_degraded_fallback: bool = True


class McpToolUpdateRequest(BaseModel):
    """Optimistic-lock approval state transition for an MCP invocation."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    approval_state: ApprovalState
    status: Optional[str] = Field(default=None, min_length=1, max_length=64)


class McpToolContractRepository:
    """Thread-safe SQLite WAL repository for R38-F12 MCP tool invocations."""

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
        self.rate_limiter = AdaptiveTokenBucketLimiter(
            capacity=60.0,
            refill_per_second=2.0,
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
        payload: McpToolCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")

        token_hash = hash_and_validate_capability_token(payload.capability_token)
        validate_tool_arguments(payload.parameter_schema, payload.arguments)

        # Persist only the token hash, never the plaintext capability token.
        sanitized_payload = payload.model_dump(
            mode="json", exclude={"capability_token"}
        )
        sanitized_payload["capability_token_hash"] = token_hash
        payload_json = canonical_json(sanitized_payload)
        payload_hash = _sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} "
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
            if degraded and not payload.allow_degraded_fallback:
                raise Batch01ValidationError(
                    "F12_PROVIDER_UNAVAILABLE: degraded fallback disabled."
                )

            needs_approval = (
                payload.risk_level in ("high", "critical")
                or payload.requires_human_approval
            )
            approval_state: ApprovalState = (
                "PENDING_APPROVAL" if needs_approval else "EXECUTED"
            )
            status = "DEGRADED" if degraded else approval_state
            now = time.time()
            rec_id = f"f12_{uuid.uuid4().hex}"
            checksum_input = canonical_json(
                {
                    "id": rec_id,
                    "tenant_id": tenant_id,
                    "tool_name": payload.tool_name,
                    "schema_version": payload.schema_version,
                    "capability_token_hash": token_hash,
                    "approval_state": approval_state,
                    "payload_hash": payload_hash,
                    "version": 1,
                }
            )
            audit_checksum = _sha256_hex(checksum_input)
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F12}
                    (id, tenant_id, idempotency_key, tool_name,
                     schema_version, capability_token_hash, approval_state,
                     requires_human_approval, risk_level, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.tool_name,
                    payload.schema_version,
                    token_hash,
                    approval_state,
                    1 if needs_approval else 0,
                    payload.risk_level,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: McpToolUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} WHERE id = ?",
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

            current_state = str(existing["approval_state"])
            target_state = payload.approval_state
            if target_state not in _ALLOWED_TRANSITIONS.get(current_state, frozenset()):
                raise Batch01ValidationError(
                    f"Invalid approval state transition: "
                    f"{current_state} -> {target_state}."
                )

            next_ver = current_ver + 1
            next_status = payload.status or target_state
            now = time.time()
            checksum_input = canonical_json(
                {
                    "prev": str(existing["audit_checksum"]),
                    "approval_state": target_state,
                    "status": next_status,
                    "version": next_ver,
                }
            )
            audit_checksum = _sha256_hex(checksum_input)
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F12}
                SET approval_state = ?, status = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    target_state,
                    next_status,
                    next_ver,
                    audit_checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F12} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F12} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F12} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
