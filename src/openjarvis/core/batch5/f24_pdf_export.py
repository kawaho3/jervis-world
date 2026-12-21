"""R38-F24: R01 Deterministic PDF & Branded Report Export.

Provides a deterministic Template-to-HTML/AST serializer with HTML escaping
for XSS prevention, SHA-256 canonical digest verification, and an offline HTML
fallback. SQLite WAL persistence supports tenant isolation and optimistic locking.
"""

from __future__ import annotations

import hashlib
import html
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
    canonical_json,
)

EVENT_TYPE_F24 = "com.kestrel.r38.r01_deterministic_pdf_branded_report_export.v1"
SLA_RENDER_MS = 900.0
ALLOWED_FORMATS = ("pdf_a", "pdf", "html")
_THEMES = {
    "kestrel-dark": "--brand-bg:#111827;--brand-text:#f3f4f6;--brand-accent:#93c5fd",
    "kestrel-light": "--brand-bg:#fff;--brand-text:#182233;--brand-accent:#244e88",
}
_STYLE = (
    "body{margin:0;background:var(--brand-bg);color:var(--brand-text);"
    "font:1rem/1.5 system-ui,sans-serif}"
    "main{max-width:48rem;margin:auto;padding:2rem}"
    "h1,h2{color:var(--brand-accent);overflow-wrap:anywhere}"
    "p{white-space:pre-wrap;overflow-wrap:anywhere}"
)


class PdfExportCreateRequest(BaseModel):
    """Create request for a deterministic PDF / branded report export job."""

    template_name: str = Field(..., min_length=1, max_length=120)
    brand_theme: str = Field(..., min_length=1, max_length=80)
    export_format: str = Field(..., pattern="^(pdf_a|pdf|html)$")
    sections: list[dict[str, str]] = Field(default_factory=list)
    render_latency_ms: float = Field(default=0.0, ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PdfExportUpdateRequest(BaseModel):
    """Optimistic-lock update request for an export job record."""

    expected_version: int = Field(..., ge=1)
    job_state: str | None = Field(default=None, pattern="^(QUEUED|RENDERED|FAILED)$")
    status: str | None = Field(default=None, min_length=2, max_length=32)
    render_latency_ms: float | None = Field(default=None, ge=0.0)
    metadata: dict[str, Any] | None = None


def serialize_deterministic_html(
    *,
    template_name: str,
    brand_theme: str,
    export_format: str,
    sections: list[dict[str, str]],
) -> dict[str, Any]:
    """Serialize report AST sections into canonical, XSS-safe HTML and SHA-256."""
    if export_format not in ALLOWED_FORMATS:
        raise Batch01ValidationError(f"Unsupported export_format '{export_format}'.")
    esc_template = html.escape(template_name.strip(), quote=True)
    esc_theme = html.escape(brand_theme.strip(), quote=True)
    esc_format = html.escape(export_format, quote=True)

    section_blocks: list[str] = []
    for idx, section in enumerate(sections):
        if not isinstance(section, dict):
            raise Batch01ValidationError(f"Section at index {idx} must be a mapping.")
        heading_raw = str(section.get("heading", ""))
        body_raw = str(section.get("body", ""))
        esc_heading = html.escape(heading_raw, quote=True)
        esc_body = html.escape(body_raw, quote=True)
        section_blocks.append(
            f'<section data-index="{idx}">'
            f"<h2>{esc_heading}</h2>"
            f"<p>{esc_body}</p>"
            f"</section>"
        )

    joined_sections = "".join(section_blocks)
    theme = _THEMES.get(brand_theme.strip(), _THEMES["kestrel-light"])
    canonical_html = (
        "<!DOCTYPE html>"
        f'<html lang="en" data-format="{esc_format}" '
        f'data-theme="{esc_theme}" data-template="{esc_template}">'
        '<head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{esc_template}</title>"
        f"<style>:root{{{theme}}}{_STYLE}</style></head>"
        f"<body><main><h1>{esc_template}</h1>{joined_sections}</main></body>"
        "</html>"
    )
    digest = hashlib.sha256(canonical_html.encode("utf-8")).hexdigest()
    return {
        "canonical_html": canonical_html,
        "deterministic_html_sha256": digest,
        "ast_sections_count": len(sections),
    }


class PdfExportRepository:
    """SQLite WAL-backed repository for R38-F24 export jobs."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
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
                CREATE TABLE IF NOT EXISTS jervis_world_document_export_jobs_f24 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    template_name TEXT NOT NULL,
                    brand_theme TEXT NOT NULL,
                    export_format TEXT NOT NULL,
                    ast_sections_count INTEGER NOT NULL DEFAULT 0,
                    deterministic_html_sha256 TEXT NOT NULL,
                    render_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    sla_met INTEGER NOT NULL DEFAULT 1,
                    job_state TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f24_tenant_updated
                    ON jervis_world_document_export_jobs_f24 (
                        tenant_id, updated_at
                    )
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        stored = json.loads(row["payload_json"])
        # Older records also contain HTML only, but let clients supply a fake
        # PDF latency. Do not expose that historical value as a measurement.
        measured = stored.get("actual_export_format") == "html"
        fallback = row["export_format"] != "html"
        status = "degraded" if fallback else "rendered"
        if row["status"] == "archived":
            status = "archived"
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "template_name": row["template_name"],
            "brand_theme": row["brand_theme"],
            "export_format": row["export_format"],
            "ast_sections_count": int(row["ast_sections_count"]),
            "deterministic_html_sha256": row["deterministic_html_sha256"],
            "actual_export_format": "html",
            "render_latency_ms": float(row["render_latency_ms"]) if measured else None,
            "sla_met": False,  # HTML serialization does not satisfy the PDF/A SLA.
            "job_state": "FALLBACK" if fallback else "RENDERED",
            "status": status,
            "version": int(row["version"]),
            "payload": stored,
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": fallback,
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: PdfExportCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.template_name.strip():
            raise Batch01ValidationError("template_name must not be empty.")
        if not payload.brand_theme.strip():
            raise Batch01ValidationError("brand_theme must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with different payload."
                    )
                return self._row_to_dict(existing), False

            started = time.perf_counter()
            rendered = serialize_deterministic_html(
                template_name=payload.template_name,
                brand_theme=payload.brand_theme,
                export_format="html",
                sections=payload.sections,
            )
            elapsed_ms = (time.perf_counter() - started) * 1000
            record_id = f"f24_{uuid.uuid4().hex[:16]}"
            now = time.time()
            degraded = payload.export_format != "html"
            job_state = "FALLBACK" if degraded else "RENDERED"
            status = "degraded" if degraded else "rendered"

            stored_payload = {
                "actual_export_format": "html",
                "rendered_html": rendered["canonical_html"],
                "metadata": payload.metadata,
            }
            stored_payload_json = canonical_json(stored_payload)
            digest = rendered["deterministic_html_sha256"]
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}:{digest}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_document_export_jobs_f24 (
                    id, tenant_id, idempotency_key, template_name,
                    brand_theme, export_format, ast_sections_count,
                    deterministic_html_sha256, render_latency_ms, sla_met,
                    job_state, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.template_name.strip(),
                    payload.brand_theme.strip(),
                    payload.export_format,
                    rendered["ast_sections_count"],
                    digest,
                    elapsed_ms,
                    0,
                    job_state,
                    status,
                    1,
                    stored_payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: PdfExportUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in (None, "archived"):
            raise Batch01ValidationError("Only archiving may change export status.")
        if payload.job_state is not None or payload.render_latency_ms is not None:
            raise Batch01ValidationError("Export state and timing are server-managed.")
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                raise PermissionError("Cross-tenant update denied")
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )

            new_status = payload.status or row["status"]
            existing_payload = json.loads(row["payload_json"])
            if payload.metadata is not None:
                existing_payload["metadata"] = payload.metadata
            new_payload_json = canonical_json(existing_payload)
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_document_export_jobs_f24 "
                "SET status = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    new_status,
                    new_version,
                    new_payload_json,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_document_export_jobs_f24 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_document_export_jobs_f24 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_document_export_jobs_f24 WHERE id = ?",
                (item_id,),
            )
            return True
