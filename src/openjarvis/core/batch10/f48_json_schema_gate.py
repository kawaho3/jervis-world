"""R38-F48: Deterministic GBNF/JSON Schema Gate.

Parses LLM text output into JSON with bounded deterministic auto-repair
(markdown fence stripping, trailing comma trimming, outer object extraction),
enforcing ``max_repairs <= 2`` and validating ``required_fields`` and
``field_types`` (string|integer|number|boolean|array|object).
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

EVENT_TYPE_F48 = "com.kestrel.r38.deterministic_gbnf_json_schema_gate.v1"
MAX_ALLOWED_REPAIRS = 2
SUPPORTED_FIELD_TYPES = frozenset(
    {"string", "integer", "number", "boolean", "array", "object"}
)
ALLOWED_STATUSES = frozenset({"validated", "failed", "reviewed", "archived"})

_FENCE_RE = re.compile(r"^\s*```(?:json|JSON)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


class SchemaGateExecuteRequest(BaseModel):
    """Execute a deterministic GBNF/JSON schema validation + repair gate."""

    schema_name: str = Field(..., min_length=1, max_length=128)
    raw_output: str = Field(..., min_length=1)
    required_fields: list[str] = Field(default_factory=list)
    field_types: dict[str, str] = Field(default_factory=dict)
    max_repairs: int = 2
    metadata: dict[str, Any] = Field(default_factory=dict)


class SchemaGateUpdateRequest(BaseModel):
    """Optimistic-lock update for a schema gate audit record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def _strip_markdown_fences(text: str) -> str:
    stripped = text.strip()
    match = _FENCE_RE.match(stripped)
    if match is not None:
        return match.group(1).strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].lstrip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return stripped


def _trim_trailing_commas(text: str) -> str:
    return _TRAILING_COMMA_RE.sub(r"\1", text)


def _extract_outer_object(text: str) -> str:
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1].strip()
    return text


def _matches_field_type(value: Any, expected_type: str) -> bool:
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


def _validate_parsed_schema(
    parsed: Any,
    required_fields: list[str],
    field_types: dict[str, str],
) -> list[str]:
    errors: list[str] = []
    if (required_fields or field_types) and not isinstance(parsed, dict):
        return ["root_must_be_object"]
    if not isinstance(parsed, dict):
        return errors

    for field_name in required_fields:
        if field_name not in parsed or parsed[field_name] is None:
            errors.append(f"missing_required_field:{field_name}")

    for field_name, expected_type in field_types.items():
        if field_name not in parsed:
            continue
        value = parsed[field_name]
        if not _matches_field_type(value, expected_type):
            errors.append(f"invalid_field_type:{field_name}:expected_{expected_type}")

    return errors


def evaluate_json_schema_gate(
    *,
    raw_output: str,
    required_fields: list[str],
    field_types: dict[str, str],
    max_repairs: int = 2,
) -> tuple[bool, int, Any, list[str]]:
    """Deterministically parse, repair (bounded), and validate JSON output."""
    if max_repairs < 0 or max_repairs > MAX_ALLOWED_REPAIRS:
        raise Batch01ValidationError(
            f"max_repairs must be between 0 and {MAX_ALLOWED_REPAIRS}."
        )
    for field_name, expected_type in field_types.items():
        if expected_type not in SUPPORTED_FIELD_TYPES:
            raise Batch01ValidationError(
                f"Unsupported field type '{expected_type}' for '{field_name}'. "
                f"Allowed: {sorted(SUPPORTED_FIELD_TYPES)}."
            )

    attempts = 0
    candidate = raw_output
    parsed: Any = None
    parse_error: str | None = None

    try:
        parsed = json.loads(candidate)
    except (json.JSONDecodeError, TypeError) as exc:
        parse_error = f"json_parse_error:{exc.msg}"

    # Repair pass 1: strip markdown fences and extract outer JSON object.
    if parse_error is not None and attempts < max_repairs:
        attempts += 1
        repaired = _strip_markdown_fences(candidate)
        repaired = _extract_outer_object(repaired)
        candidate = repaired
        try:
            parsed = json.loads(candidate)
            parse_error = None
        except (json.JSONDecodeError, TypeError) as exc:
            parse_error = f"json_parse_error:{exc.msg}"

    # Repair pass 2: trim trailing commas and re-extract outer object.
    if parse_error is not None and attempts < max_repairs:
        attempts += 1
        repaired = _trim_trailing_commas(candidate)
        repaired = _extract_outer_object(repaired)
        candidate = repaired
        try:
            parsed = json.loads(candidate)
            parse_error = None
        except (json.JSONDecodeError, TypeError) as exc:
            parse_error = f"json_parse_error:{exc.msg}"

    if parse_error is not None:
        return False, attempts, {}, [parse_error]

    validation_errors = _validate_parsed_schema(parsed, required_fields, field_types)
    is_valid = len(validation_errors) == 0
    return is_valid, attempts, parsed, validation_errors


class JsonSchemaGateRepository:
    """SQLite WAL-backed repository for R38-F48 schema gate runs."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_schema_gate_runs_f48 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    schema_name TEXT NOT NULL,
                    valid INTEGER NOT NULL DEFAULT 0,
                    repair_attempts INTEGER NOT NULL DEFAULT 0,
                    parsed_json TEXT NOT NULL,
                    validation_errors_json TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f48_tenant_updated
                    ON jervis_world_schema_gate_runs_f48
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "schema_name": row["schema_name"],
            "valid": bool(row["valid"]),
            "repair_attempts": int(row["repair_attempts"]),
            "parsed": json.loads(row["parsed_json"]),
            "validation_errors": json.loads(row["validation_errors_json"]),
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
        payload: SchemaGateExecuteRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.schema_name.strip():
            raise Batch01ValidationError("schema_name must not be empty.")
        if payload.max_repairs < 0 or payload.max_repairs > MAX_ALLOWED_REPAIRS:
            raise Batch01ValidationError(
                f"max_repairs must be between 0 and {MAX_ALLOWED_REPAIRS}."
            )

        is_valid, repair_attempts, parsed, errors = evaluate_json_schema_gate(
            raw_output=payload.raw_output,
            required_fields=payload.required_fields,
            field_types=payload.field_types,
            max_repairs=payload.max_repairs,
        )

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_schema_gate_runs_f48 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f48_{uuid.uuid4().hex[:16]}"
            status = "validated" if is_valid else "failed"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.schema_name}:"
                f"{int(is_valid)}:{repair_attempts}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_schema_gate_runs_f48 (
                    id, tenant_id, idempotency_key, schema_name, valid,
                    repair_attempts, parsed_json, validation_errors_json,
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
                    payload.schema_name,
                    1 if is_valid else 0,
                    repair_attempts,
                    canonical_json(parsed),
                    canonical_json(errors),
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
                "SELECT * FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_schema_gate_runs_f48 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: SchemaGateUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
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
                "UPDATE jervis_world_schema_gate_runs_f48 "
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
                "SELECT * FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_schema_gate_runs_f48 WHERE id = ?",
                (item_id,),
            )
            return True
