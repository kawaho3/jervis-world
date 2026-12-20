"""R38-F33: Full i18n, RTL & Regional Compliance Pack.

Implements RTL text-direction auto-derivation/validation (ar, he, fa, ur),
balanced ICU message brace validation, real gzip bundle compression with
SHA-256 checksums, and < 15KB gzipped per-locale bundle SLA tracking
backed by SQLite WAL.
"""

from __future__ import annotations

import gzip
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

EVENT_TYPE_F33 = "com.kestrel.r38.full_i18n_rtl_regional_compliance_pack.v1"
MAX_GZIP_SIZE_BYTES = 15360
RTL_LOCALE_PREFIXES = ("ar", "he", "fa", "ur")
VALID_DIRECTIONS = ("ltr", "rtl")
VALID_COMPLIANCE_REGIONS = ("EU_GDPR", "US_CCPA", "IN_DPDP", "APAC_PDPA")
ALLOWED_STATUSES = frozenset({"active", "draft", "deprecated", "archived"})


class I18nBundleCreateRequest(BaseModel):
    """Create request for a regional i18n override bundle."""

    locale_code: str = Field(..., min_length=2, max_length=35)
    text_direction: str | None = Field(default=None, min_length=3, max_length=3)
    compliance_region: str = Field(..., min_length=2, max_length=32)
    messages: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class I18nBundleUpdateRequest(BaseModel):
    """Optimistic-lock update request for an i18n override bundle."""

    expected_version: int = Field(..., ge=1)
    text_direction: str | None = Field(default=None, min_length=3, max_length=3)
    compliance_region: str | None = Field(default=None, min_length=2, max_length=32)
    messages: dict[str, str] | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)


def is_rtl_locale(locale_code: str) -> bool:
    """Return True if the locale code uses a right-to-left script."""
    normalized = locale_code.strip().lower().replace("_", "-")
    primary = normalized.split("-", 1)[0]
    return primary in RTL_LOCALE_PREFIXES


def resolve_text_direction(
    locale_code: str,
    text_direction: str | None = None,
) -> str:
    """Auto-derive or validate text_direction ('ltr' or 'rtl') for a locale."""
    cleaned_locale = locale_code.strip()
    if not cleaned_locale:
        raise Batch01ValidationError("locale_code must not be empty.")
    expected_rtl = is_rtl_locale(cleaned_locale)
    if text_direction is None:
        return "rtl" if expected_rtl else "ltr"
    normalized_dir = text_direction.strip().lower()
    if normalized_dir not in VALID_DIRECTIONS:
        raise Batch01ValidationError(
            f"Invalid text_direction '{text_direction}'. Allowed: 'ltr' or 'rtl'."
        )
    if expected_rtl and normalized_dir != "rtl":
        raise Batch01ValidationError(
            f"Locale '{cleaned_locale}' requires text_direction='rtl'."
        )
    return normalized_dir


def validate_compliance_region(compliance_region: str) -> str:
    """Validate compliance_region against supported regional frameworks."""
    region = compliance_region.strip().upper()
    if region not in VALID_COMPLIANCE_REGIONS:
        raise Batch01ValidationError(
            f"Invalid compliance_region '{compliance_region}'. "
            f"Allowed: {list(VALID_COMPLIANCE_REGIONS)}."
        )
    return region


def validate_icu_braces(messages: dict[str, str]) -> dict[str, str]:
    """Validate that every ICU message string has balanced '{' and '}' braces."""
    if not isinstance(messages, dict):
        raise Batch01ValidationError("messages must be a JSON object.")
    validated: dict[str, str] = {}
    for key, value in messages.items():
        if not isinstance(key, str) or not key.strip():
            raise Batch01ValidationError("Message keys must be non-empty strings.")
        if not isinstance(value, str):
            raise Batch01ValidationError(
                f"Message value for key '{key}' must be a string."
            )
        depth = 0
        for ch in value:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    raise Batch01ValidationError(
                        f"Unbalanced ICU braces in message '{key}'."
                    )
        if depth != 0:
            raise Batch01ValidationError(f"Unbalanced ICU braces in message '{key}'.")
        validated[key] = value
    return validated


def compress_message_bundle(
    messages: dict[str, str],
) -> tuple[str, int, str, bool]:
    """Serialize, gzip-compress, hash, and check SLA for a message bundle."""
    messages_json = canonical_json(messages)
    compressed = gzip.compress(messages_json.encode("utf-8"))
    gzip_size_bytes = len(compressed)
    bundle_sha256 = hashlib.sha256(compressed).hexdigest()
    sla_met = gzip_size_bytes < MAX_GZIP_SIZE_BYTES
    return messages_json, gzip_size_bytes, bundle_sha256, sla_met


class I18nComplianceRepository:
    """SQLite WAL-backed repository for R38-F33 i18n override bundles."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_i18n_override_bundles_f33 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    locale_code TEXT NOT NULL,
                    text_direction TEXT NOT NULL,
                    compliance_region TEXT NOT NULL,
                    messages_json TEXT NOT NULL,
                    gzip_size_bytes INTEGER NOT NULL,
                    bundle_sha256 TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f33_tenant_updated
                    ON jervis_world_i18n_override_bundles_f33
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "locale_code": row["locale_code"],
            "text_direction": row["text_direction"],
            "compliance_region": row["compliance_region"],
            "messages": json.loads(row["messages_json"]),
            "gzip_size_bytes": row["gzip_size_bytes"],
            "bundle_sha256": row["bundle_sha256"],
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
        payload: I18nBundleCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            locale_code = payload.locale_code.strip()
            direction = resolve_text_direction(locale_code, payload.text_direction)
            region = validate_compliance_region(payload.compliance_region)
            messages = validate_icu_braces(payload.messages)
            messages_json, gzip_size, bundle_sha, sla_met = compress_message_bundle(
                messages
            )

            record_id = f"f33_{uuid.uuid4().hex[:16]}"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{locale_code}:{direction}:"
                f"{region}:{bundle_sha}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_i18n_override_bundles_f33 (
                    id, tenant_id, idempotency_key, locale_code,
                    text_direction, compliance_region, messages_json,
                    gzip_size_bytes, bundle_sha256, sla_met, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    locale_code,
                    direction,
                    region,
                    messages_json,
                    gzip_size,
                    bundle_sha,
                    1 if sla_met else 0,
                    "active",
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
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: I18nBundleUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 WHERE id = ?",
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

            locale_code = str(row["locale_code"])
            new_direction = (
                resolve_text_direction(locale_code, payload.text_direction)
                if payload.text_direction is not None
                else str(row["text_direction"])
            )
            new_region = (
                validate_compliance_region(payload.compliance_region)
                if payload.compliance_region is not None
                else str(row["compliance_region"])
            )
            if payload.messages is not None:
                validated_msgs = validate_icu_braces(payload.messages)
                new_msgs_json, new_gzip, new_sha, new_sla = compress_message_bundle(
                    validated_msgs
                )
            else:
                new_msgs_json = str(row["messages_json"])
                new_gzip = int(row["gzip_size_bytes"])
                new_sha = str(row["bundle_sha256"])
                new_sla = bool(row["sla_met"])

            new_status = payload.status or str(row["status"])
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{locale_code}:"
                f"{new_direction}:{new_region}:{new_sha}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_i18n_override_bundles_f33 "
                "SET text_direction = ?, compliance_region = ?, "
                "messages_json = ?, gzip_size_bytes = ?, bundle_sha256 = ?, "
                "sla_met = ?, status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_direction,
                    new_region,
                    new_msgs_json,
                    new_gzip,
                    new_sha,
                    1 if new_sla else 0,
                    new_status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_i18n_override_bundles_f33 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_i18n_override_bundles_f33 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_i18n_override_bundles_f33 WHERE id = ?",
                (item_id,),
            )
            return True
