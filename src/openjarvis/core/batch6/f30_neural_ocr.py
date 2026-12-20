"""R38-F30: R34 Neural OCR & R43 Attachment Ingestion.

Implements deterministic confidence-routed OCR engine selection
(tesseract|surya|paddle|minicpm_v), normalized word bounding-box validation,
deterministic Markdown table rendering, and < 180ms/page CPU fast-path SLA
tracking backed by SQLite WAL.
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

EVENT_TYPE_F30 = "com.kestrel.r38.r34_neural_ocr_r43_attachment_ingestion.v1"
MAX_MS_PER_PAGE = 180.0
VALID_ENGINES = ("tesseract", "surya", "paddle", "minicpm_v")
ALLOWED_STATUSES = frozenset({"extracted", "reviewed", "failed", "archived"})
_COORD_KEYS = ("x", "y", "w", "h")


class OcrExtractionCreateRequest(BaseModel):
    """Create request to ingest an attachment and persist OCR extraction."""

    attachment_name: str = Field(..., min_length=1, max_length=255)
    mime_type: str = Field(..., min_length=3, max_length=120)
    page_count: int = Field(default=1, ge=1, le=5000)
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    word_boxes: list[dict[str, Any]] = Field(default_factory=list)
    table_rows: list[list[str]] | None = None
    ms_per_page: float = Field(default=0.0, ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class OcrExtractionUpdateRequest(BaseModel):
    """Optimistic-lock update for an OCR extraction job."""

    expected_version: int = Field(..., ge=1)
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)
    word_boxes: list[dict[str, Any]] | None = None
    table_rows: list[list[str]] | None = None
    ms_per_page: float | None = Field(default=None, ge=0.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)


def select_ocr_engine(confidence_score: float) -> str:
    """Route deterministically to an OCR engine from confidence (0.0..1.0)."""
    if (
        isinstance(confidence_score, bool)
        or not isinstance(confidence_score, (int, float))
        or confidence_score < 0.0
        or confidence_score > 1.0
    ):
        raise Batch01ValidationError("confidence_score must be between 0.0 and 1.0.")
    if confidence_score >= 0.90:
        return "tesseract"
    if confidence_score >= 0.75:
        return "surya"
    if confidence_score >= 0.55:
        return "paddle"
    return "minicpm_v"


def normalize_word_boxes(
    word_boxes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate and normalize OCR word bounding boxes to [0.0, 1.0]."""
    normalized: list[dict[str, Any]] = []
    for idx, box in enumerate(word_boxes):
        if not isinstance(box, dict):
            raise Batch01ValidationError(f"word_boxes[{idx}] must be an object.")
        text = box.get("text")
        if not isinstance(text, str):
            raise Batch01ValidationError(f"word_boxes[{idx}].text must be a string.")
        entry: dict[str, Any] = {"text": text.strip()}
        for key in _COORD_KEYS:
            val = box.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise Batch01ValidationError(
                    f"word_boxes[{idx}].{key} must be a number in [0.0, 1.0]."
                )
            fval = float(val)
            if fval < 0.0 or fval > 1.0:
                raise Batch01ValidationError(
                    f"word_boxes[{idx}].{key}={fval} out of range [0.0, 1.0]."
                )
            entry[key] = round(fval, 6)
        normalized.append(entry)
    return normalized


def _escape_md_cell(value: str) -> str:
    return value.replace("\r\n", " ").replace("\n", " ").replace("|", r"\|")


def render_markdown_table(table_rows: list[list[str]] | None) -> str:
    """Render optional table rows into a normalized Markdown table."""
    if not table_rows:
        return ""
    width = max(len(row) for row in table_rows)
    if width == 0:
        return ""
    lines: list[str] = []
    for r_idx, row in enumerate(table_rows):
        padded = list(row) + [""] * (width - len(row))
        cells = [_escape_md_cell(str(cell).strip()) for cell in padded]
        lines.append("| " + " | ".join(cells) + " |")
        if r_idx == 0:
            lines.append("| " + " | ".join(["---"] * width) + " |")
    return "\n".join(lines)


class NeuralOcrRepository:
    """SQLite WAL-backed repository for R38-F30 OCR extraction jobs."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_ocr_extraction_jobs_f30 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    attachment_name TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    page_count INTEGER NOT NULL DEFAULT 1,
                    confidence_score DOUBLE PRECISION NOT NULL,
                    selected_engine TEXT NOT NULL,
                    word_boxes_json TEXT NOT NULL,
                    markdown_table TEXT NOT NULL,
                    ms_per_page DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    sla_met INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f30_tenant_updated
                    ON jervis_world_ocr_extraction_jobs_f30
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "attachment_name": row["attachment_name"],
            "mime_type": row["mime_type"],
            "page_count": row["page_count"],
            "confidence_score": row["confidence_score"],
            "selected_engine": row["selected_engine"],
            "word_boxes": json.loads(row["word_boxes_json"]),
            "markdown_table": row["markdown_table"],
            "ms_per_page": row["ms_per_page"],
            "sla_met": bool(row["sla_met"]),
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
        payload: OcrExtractionCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            selected_engine = select_ocr_engine(payload.confidence_score)
            normalized_boxes = normalize_word_boxes(payload.word_boxes)
            word_boxes_json = canonical_json(normalized_boxes)
            markdown_table = render_markdown_table(payload.table_rows)
            sla_met = 1 if payload.ms_per_page < MAX_MS_PER_PAGE else 0

            record_id = f"f30_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{selected_engine}:"
                f"{payload.confidence_score}:{markdown_table}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_ocr_extraction_jobs_f30 (
                    id, tenant_id, idempotency_key, attachment_name,
                    mime_type, page_count, confidence_score, selected_engine,
                    word_boxes_json, markdown_table, ms_per_page, sla_met,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.attachment_name,
                    payload.mime_type,
                    payload.page_count,
                    payload.confidence_score,
                    selected_engine,
                    word_boxes_json,
                    markdown_table,
                    payload.ms_per_page,
                    sla_met,
                    "extracted",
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
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: OcrExtractionUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 WHERE id = ?",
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

            new_confidence = (
                payload.confidence_score
                if payload.confidence_score is not None
                else float(row["confidence_score"])
            )
            new_engine = select_ocr_engine(new_confidence)
            new_boxes_json = (
                canonical_json(normalize_word_boxes(payload.word_boxes))
                if payload.word_boxes is not None
                else str(row["word_boxes_json"])
            )
            new_markdown = (
                render_markdown_table(payload.table_rows)
                if payload.table_rows is not None
                else str(row["markdown_table"])
            )
            new_ms = (
                payload.ms_per_page
                if payload.ms_per_page is not None
                else float(row["ms_per_page"])
            )
            new_sla_met = 1 if new_ms < MAX_MS_PER_PAGE else 0
            new_status = payload.status or str(row["status"])
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_engine}:"
                f"{new_confidence}:{new_markdown}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_ocr_extraction_jobs_f30 "
                "SET confidence_score = ?, selected_engine = ?, "
                "word_boxes_json = ?, markdown_table = ?, ms_per_page = ?, "
                "sla_met = ?, status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_confidence,
                    new_engine,
                    new_boxes_json,
                    new_markdown,
                    new_ms,
                    new_sla_met,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_ocr_extraction_jobs_f30 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_ocr_extraction_jobs_f30 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_ocr_extraction_jobs_f30 WHERE id = ?",
                (item_id,),
            )
            return True
