"""R38-F19: Zero-Friction Importer & Interactive Templates.

Implements a progressive-disclosure onboarding state machine with real template
schema validation, format-aware record checking, SQLite WAL persistence,
SHA-256 audit checksums, idempotency, optimistic locking, and per-tenant
rate limiting and circuit breaking.
"""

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
from openjarvis.core.batch4._f19_knowledge import ImportKnowledgeIndex
from openjarvis.core.batch4._f19_source import MAX_SOURCE_CHARS, parse_source

EVENT_TYPE_F19 = "com.kestrel.r38.zero_friction_importer_interactive_templates.v1"

ALLOWED_SOURCE_FORMATS = frozenset({"json", "csv", "markdown", "yaml"})

STEP_PROGRESS: dict[str, int] = {
    "INIT": 20,
    "VALIDATED": 50,
    "PREVIEWED": 75,
    "IMPORTED": 100,
    "FAILED": 0,
}

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "INIT": frozenset({"VALIDATED", "FAILED"}),
    "VALIDATED": frozenset({"PREVIEWED", "FAILED"}),
    "PREVIEWED": frozenset({"IMPORTED", "FAILED"}),
    "IMPORTED": frozenset(),
    "FAILED": frozenset({"INIT"}),
}

TEMPLATE_SCHEMAS: dict[str, tuple[str, ...]] = {
    "starter-agents": ("name", "role", "model"),
    "knowledge-base": ("title", "content"),
    "workflow-pack": ("workflow_id", "steps"),
    "blank": (),
}


class OnboardingCreateRequest(BaseModel):
    """Create request for an R38-F19 onboarding import session."""

    template_id: str = Field(..., min_length=2, max_length=64)
    source_format: str = Field(
        ...,
        pattern="^(json|csv|markdown|yaml)$",
    )
    onboarding_step: str = Field(
        default="INIT",
        pattern="^(INIT|VALIDATED|PREVIEWED|IMPORTED|FAILED)$",
    )
    records: list[dict[str, Any]] = Field(default_factory=list, max_length=1000)
    source_text: str | None = Field(default=None, max_length=MAX_SOURCE_CHARS)
    metadata: dict[str, Any] = Field(default_factory=dict)


class OnboardingUpdateRequest(BaseModel):
    """Optimistic-lock update request for an R38-F19 onboarding session."""

    expected_version: int = Field(..., ge=1)
    onboarding_step: str | None = Field(
        default=None,
        pattern="^(INIT|VALIDATED|PREVIEWED|IMPORTED|FAILED)$",
    )
    records: list[dict[str, Any]] | None = Field(default=None, max_length=1000)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    metadata: dict[str, Any] | None = None


def validate_template_records(
    *,
    template_id: str,
    records: list[dict[str, Any]],
) -> list[str]:
    """Validate records against the required fields of the chosen template."""
    if template_id not in TEMPLATE_SCHEMAS:
        raise Batch01ValidationError(
            f"Unknown template_id '{template_id}'. Allowed: {sorted(TEMPLATE_SCHEMAS)}."
        )
    required_fields = TEMPLATE_SCHEMAS[template_id]
    errors: list[str] = []
    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"row {idx}: record must be an object")
            continue
        for field in required_fields:
            if field not in record or record[field] is None:
                errors.append(f"row {idx}: missing required field '{field}'")
                continue
            value = record[field]
            if template_id == "knowledge-base":
                limit = 200 if field == "title" else MAX_SOURCE_CHARS
                if not isinstance(value, str) or len(value) > limit:
                    errors.append(
                        f"row {idx}: '{field}' must be text "
                        f"of at most {limit} characters"
                    )
                    continue
            if isinstance(value, str) and not value.strip():
                errors.append(f"row {idx}: empty required field '{field}'")
            elif isinstance(value, (list, dict)) and len(value) == 0:
                errors.append(f"row {idx}: empty required field '{field}'")
    return errors


def validate_step_transition(current_step: str, next_step: str) -> None:
    """Enforce progressive disclosure state machine transitions."""
    if next_step not in STEP_PROGRESS:
        raise Batch01ValidationError(
            f"Invalid onboarding_step '{next_step}'. Allowed: {sorted(STEP_PROGRESS)}."
        )
    allowed = ALLOWED_TRANSITIONS.get(current_step, frozenset())
    if next_step not in allowed:
        raise Batch01ValidationError(
            f"Invalid transition from '{current_step}' to '{next_step}'. "
            f"Allowed: {sorted(allowed)}."
        )


def _derive_status(step: str) -> str:
    if step == "IMPORTED":
        return "completed"
    if step == "FAILED":
        return "failed"
    return "in_progress"


class OnboardingImporterRepository:
    """SQLite WAL-backed repository for R38-F19 onboarding import sessions."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self.knowledge = ImportKnowledgeIndex(db_path)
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
                CREATE TABLE IF NOT EXISTS jervis_world_onboarding_progress_f19 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    template_id TEXT NOT NULL,
                    source_format TEXT NOT NULL,
                    onboarding_step TEXT NOT NULL,
                    imported_count INTEGER NOT NULL DEFAULT 0,
                    validation_errors_json TEXT NOT NULL,
                    progress_pct INTEGER NOT NULL DEFAULT 0,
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
                CREATE INDEX IF NOT EXISTS idx_f19_tenant_updated
                    ON jervis_world_onboarding_progress_f19
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        payload = json.loads(row["payload_json"])
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "template_id": row["template_id"],
            "source_format": row["source_format"],
            "onboarding_step": row["onboarding_step"],
            "imported_count": row["imported_count"],
            "validation_errors": json.loads(row["validation_errors_json"]),
            "progress_pct": row["progress_pct"],
            "status": row["status"],
            "version": row["version"],
            "payload": payload,
            "indexed_knowledge_count": payload.get("indexed_knowledge_count", 0),
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _compute_checksum(
        self,
        *,
        item_id: str,
        tenant_id: str,
        version: int,
        onboarding_step: str,
        payload_hash: str,
    ) -> str:
        raw = f"{item_id}:{tenant_id}:{version}:{onboarding_step}:{payload_hash}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: OnboardingCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.source_format not in ALLOWED_SOURCE_FORMATS:
            raise Batch01ValidationError(
                f"Invalid source_format '{payload.source_format}'."
            )
        if payload.template_id not in TEMPLATE_SCHEMAS:
            raise Batch01ValidationError(
                f"Unknown template_id '{payload.template_id}'. "
                f"Allowed: {sorted(TEMPLATE_SCHEMAS)}."
            )

        if payload.onboarding_step != "INIT":
            raise Batch01ValidationError("A new import must begin at INIT.")
        if payload.source_text is not None and "records" in payload.model_fields_set:
            raise Batch01ValidationError("Send source_text or records, not both.")
        payload_dict = payload.model_dump(exclude={"source_text"})
        if payload.source_text is not None:
            payload_dict["records"] = parse_source(
                payload.source_text, payload.source_format
            )
        records = payload_dict["records"]
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_onboarding_progress_f19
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

            validation_errors = validate_template_records(
                template_id=payload.template_id, records=records
            )
            step = "INIT"
            progress_pct = STEP_PROGRESS[step]
            imported_count = 0
            status = _derive_status(step)
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            self._degraded_tenants.discard(tenant_id)
            self.circuit_breaker.record_success(tenant_id)

            record_id = f"f19_{uuid.uuid4().hex[:16]}"
            now = time.time()
            audit_checksum = self._compute_checksum(
                item_id=record_id,
                tenant_id=tenant_id,
                version=1,
                onboarding_step=step,
                payload_hash=payload_hash,
            )

            conn.execute(
                """
                INSERT INTO jervis_world_onboarding_progress_f19 (
                    id, tenant_id, idempotency_key, template_id, source_format,
                    onboarding_step, imported_count, validation_errors_json,
                    progress_pct, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.template_id,
                    payload.source_format,
                    step,
                    imported_count,
                    canonical_json(validation_errors),
                    progress_pct,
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
                "SELECT * FROM jervis_world_onboarding_progress_f19 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(
        self,
        tenant_id: str,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_onboarding_progress_f19
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def list_searchable_imports(
        self,
        tenant_id: str,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, updated_at,
                       json_extract(payload_json, '$.indexed_knowledge_count')
                           AS indexed_knowledge_count
                FROM jervis_world_onboarding_progress_f19
                WHERE tenant_id = ? AND onboarding_step = 'IMPORTED'
                  AND status != 'archived'
                  AND json_type(payload_json, '$.indexed_knowledge_count') = 'integer'
                  AND json_extract(payload_json, '$.indexed_knowledge_count') > 0
                ORDER BY updated_at DESC, id ASC
                LIMIT 20
                """,
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_onboarding_progress_f19 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: OnboardingUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"in_progress", "completed", "failed", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM jervis_world_onboarding_progress_f19 WHERE id = ?",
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

            current_payload = json.loads(row["payload_json"])
            current_records = current_payload.get("records", [])
            next_records = (
                payload.records if payload.records is not None else current_records
            )
            current_step = row["onboarding_step"]
            next_step = payload.onboarding_step or current_step

            if payload.records is not None and not (
                current_step == "INIT"
                or (current_step == "FAILED" and next_step == "INIT")
            ):
                raise Batch01ValidationError(
                    "Validated or reviewed records cannot be replaced."
                )
            if payload.onboarding_step is not None:
                validate_step_transition(current_step, next_step)

            validation_errors = validate_template_records(
                template_id=row["template_id"],
                records=next_records,
            )
            if next_step in {"VALIDATED", "PREVIEWED", "IMPORTED"}:
                if not next_records:
                    raise Batch01ValidationError(
                        f"Cannot advance to {next_step} with empty records."
                    )
                if validation_errors:
                    raise Batch01ValidationError(
                        f"Cannot advance to {next_step} with validation errors: "
                        f"{'; '.join(validation_errors[:5])}"
                    )

            progress_pct = STEP_PROGRESS[next_step]
            imported_count = (
                len(next_records)
                if next_step == "IMPORTED" and not validation_errors
                else int(row["imported_count"])
            )
            derived_status = _derive_status(next_step)
            if payload.status not in (None, "archived", derived_status):
                raise Batch01ValidationError("Status must match the onboarding step.")
            new_status = payload.status or (
                "archived" if row["status"] == "archived" else derived_status
            )

            if (
                current_step == "PREVIEWED"
                and next_step == "IMPORTED"
                and row["template_id"] == "knowledge-base"
            ):
                current_payload["indexed_knowledge_count"] = self.knowledge.install(
                    tenant_id, item_id, next_records
                )
            current_payload["records"] = next_records
            current_payload["onboarding_step"] = next_step
            if payload.metadata is not None:
                current_payload["metadata"] = payload.metadata

            new_version = int(row["version"]) + 1
            now = time.time()
            new_json = canonical_json(current_payload)
            new_hash = hashlib.sha256(new_json.encode("utf-8")).hexdigest()
            new_checksum = self._compute_checksum(
                item_id=item_id,
                tenant_id=tenant_id,
                version=new_version,
                onboarding_step=next_step,
                payload_hash=new_hash,
            )

            conn.execute(
                """
                UPDATE jervis_world_onboarding_progress_f19
                SET onboarding_step = ?, imported_count = ?,
                    validation_errors_json = ?, progress_pct = ?, status = ?,
                    version = ?, payload_json = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND version = ?
                """,
                (
                    next_step,
                    imported_count,
                    canonical_json(validation_errors),
                    progress_pct,
                    new_status,
                    new_version,
                    new_json,
                    new_checksum,
                    now,
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_onboarding_progress_f19 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_onboarding_progress_f19 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            self.knowledge.delete(tenant_id, item_id)
            conn.execute(
                "DELETE FROM jervis_world_onboarding_progress_f19 WHERE id = ?",
                (item_id,),
            )
            return True
