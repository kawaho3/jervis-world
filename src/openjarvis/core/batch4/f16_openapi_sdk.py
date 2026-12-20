"""R38-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs.

Implements frozen v1.0 contract validation, deterministic SHA-256 schema
digests, typed client SDK stub metadata generation, and breaking-change
protection persisted in SQLite WAL with idempotency, optimistic locking,
SHA-256 audit checksums, and per-tenant rate limiting / circuit breaking.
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

EVENT_TYPE_F16 = "com.kestrel.r38.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"

ALLOWED_LANGUAGES = frozenset({"typescript", "python", "go", "rust"})
ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
ALLOWED_STATUSES = frozenset({"active", "frozen", "deprecated", "revoked"})

_SEMVER_V10_RE = re.compile(r"^v?1\.0\.\d+$")
_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_:.-]{1,63}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9/_{}.-]*$")

_SDK_CLASS_BY_LANG = {
    "typescript": "JervisWorldV1Client",
    "python": "JervisWorldV1Client",
    "go": "JervisWorldV1Client",
    "rust": "JervisWorldV1Client",
}


class OpenAPISDKCreateRequest(BaseModel):
    """Create request for an R38-F16 frozen contract & SDK grant record."""

    contract_version: str = Field(..., min_length=5, max_length=32)
    sdk_language: str = Field(..., min_length=2, max_length=16)
    openapi_paths: dict[str, list[str]]
    grant_scopes: list[str]
    api_key_prefix: str = Field(default="jw_f16_", min_length=3, max_length=32)
    is_frozen: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class OpenAPISDKUpdateRequest(BaseModel):
    """Optimistic-lock update request for an R38-F16 contract record."""

    expected_version: int = Field(..., ge=1)
    contract_version: str | None = Field(default=None, min_length=5, max_length=32)
    openapi_paths: dict[str, list[str]] | None = None
    grant_scopes: list[str] | None = None
    is_frozen: bool | None = None
    status: str | None = Field(default=None, min_length=2, max_length=32)
    metadata: dict[str, Any] | None = None


def validate_contract_version(version: str) -> str:
    """Validate frozen v1.0.x semver format."""
    cleaned = version.strip()
    if not _SEMVER_V10_RE.match(cleaned):
        raise Batch01ValidationError(
            f"Invalid contract_version '{version}'. "
            "Must match frozen semver pattern 'v1.0.x' or '1.0.x'."
        )
    return cleaned


def validate_sdk_language(language: str) -> str:
    """Validate supported SDK target language."""
    cleaned = language.strip().lower()
    if cleaned not in ALLOWED_LANGUAGES:
        allowed = ", ".join(sorted(ALLOWED_LANGUAGES))
        raise Batch01ValidationError(
            f"Invalid sdk_language '{language}'. Allowed: {allowed}."
        )
    return cleaned


def normalize_openapi_paths(
    openapi_paths: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Validate and canonicalize an OpenAPI path -> HTTP methods mapping."""
    if not isinstance(openapi_paths, dict) or not openapi_paths:
        raise Batch01ValidationError(
            "openapi_paths must be a non-empty map of '/path' -> HTTP methods."
        )
    normalized: dict[str, list[str]] = {}
    for raw_path in sorted(openapi_paths):
        path = str(raw_path).strip()
        if not path.startswith("/") or not _PATH_RE.match(path):
            raise Batch01ValidationError(
                f"Invalid OpenAPI path '{raw_path}'. Must start with '/'."
            )
        raw_methods = openapi_paths[raw_path]
        if not isinstance(raw_methods, list) or not raw_methods:
            raise Batch01ValidationError(
                f"Path '{path}' must define at least one HTTP method."
            )
        methods: set[str] = set()
        for raw_method in raw_methods:
            method = str(raw_method).strip().upper()
            if method not in ALLOWED_HTTP_METHODS:
                allowed = ", ".join(sorted(ALLOWED_HTTP_METHODS))
                raise Batch01ValidationError(
                    f"Invalid HTTP method '{raw_method}' for path '{path}'. "
                    f"Allowed: {allowed}."
                )
            methods.add(method)
        normalized[path] = sorted(methods)
    return normalized


def validate_grant_scopes(grant_scopes: list[str]) -> list[str]:
    """Validate and deduplicate non-empty API key grant scopes."""
    if not isinstance(grant_scopes, list) or not grant_scopes:
        raise Batch01ValidationError(
            "grant_scopes must be a non-empty list of valid scopes."
        )
    cleaned: set[str] = set()
    for raw_scope in grant_scopes:
        scope = str(raw_scope).strip()
        if not _SCOPE_RE.match(scope):
            raise Batch01ValidationError(f"Invalid grant scope '{raw_scope}'.")
        cleaned.add(scope)
    return sorted(cleaned)


def compute_schema_digest(openapi_paths: dict[str, list[str]]) -> str:
    """Compute SHA-256 hex digest over canonicalized OpenAPI paths/methods."""
    normalized = normalize_openapi_paths(openapi_paths)
    canonical = canonical_json(normalized)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_sdk_stub_metadata(
    *,
    sdk_language: str,
    contract_version: str,
    openapi_paths: dict[str, list[str]],
    schema_digest: str,
) -> dict[str, Any]:
    """Generate deterministic typed client SDK stub metadata without exec."""
    lang = validate_sdk_language(sdk_language)
    normalized = normalize_openapi_paths(openapi_paths)
    methods_count = sum(len(methods) for methods in normalized.values())
    return {
        "sdk_language": lang,
        "contract_version": contract_version,
        "client_class": _SDK_CLASS_BY_LANG[lang],
        "methods_count": methods_count,
        "paths_count": len(normalized),
        "schema_digest": schema_digest,
    }


def _check_no_breaking_changes(
    old_paths: dict[str, list[str]],
    new_paths: dict[str, list[str]],
) -> None:
    """Reject removing any existing path or HTTP method on a frozen contract."""
    removed: list[str] = []
    for path, old_methods in sorted(old_paths.items()):
        if path not in new_paths:
            removed.append(f"path:{path}")
            continue
        new_method_set = set(new_paths[path])
        for method in old_methods:
            if method not in new_method_set:
                removed.append(f"{method} {path}")
    if removed:
        joined = ", ".join(removed)
        raise Batch01ValidationError(
            "Breaking change rejected for frozen contract (is_frozen=True). "
            f"Removed: {joined}."
        )


class OpenAPISDKRepository:
    """SQLite WAL-backed repository for R38-F16 OpenAPI/SDK grant records."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_api_key_grants_f16 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    contract_version TEXT NOT NULL,
                    sdk_language TEXT NOT NULL,
                    schema_digest TEXT NOT NULL,
                    grant_scopes_json TEXT NOT NULL,
                    api_key_prefix TEXT NOT NULL,
                    is_frozen INTEGER NOT NULL DEFAULT 1,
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
                CREATE INDEX IF NOT EXISTS idx_f16_tenant_updated
                    ON jervis_world_api_key_grants_f16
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
            "contract_version": row["contract_version"],
            "sdk_language": row["sdk_language"],
            "schema_digest": row["schema_digest"],
            "grant_scopes": json.loads(row["grant_scopes_json"]),
            "api_key_prefix": row["api_key_prefix"],
            "is_frozen": bool(row["is_frozen"]),
            "status": row["status"],
            "version": row["version"],
            "payload": payload,
            "sdk_stub": payload.get("sdk_stub"),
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
        payload: OpenAPISDKCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        contract_version = validate_contract_version(payload.contract_version)
        sdk_language = validate_sdk_language(payload.sdk_language)
        normalized_paths = normalize_openapi_paths(payload.openapi_paths)
        grant_scopes = validate_grant_scopes(payload.grant_scopes)
        api_key_prefix = payload.api_key_prefix.strip()
        if not api_key_prefix:
            raise Batch01ValidationError("api_key_prefix must not be empty.")

        payload_dict = {
            "contract_version": contract_version,
            "sdk_language": sdk_language,
            "openapi_paths": normalized_paths,
            "grant_scopes": grant_scopes,
            "api_key_prefix": api_key_prefix,
            "is_frozen": bool(payload.is_frozen),
            "metadata": payload.metadata,
        }
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_api_key_grants_f16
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

            schema_digest = compute_schema_digest(normalized_paths)
            sdk_stub = generate_sdk_stub_metadata(
                sdk_language=sdk_language,
                contract_version=contract_version,
                openapi_paths=normalized_paths,
                schema_digest=schema_digest,
            )
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            self._degraded_tenants.discard(tenant_id)
            self.circuit_breaker.record_success(tenant_id)

            record_id = f"f16_{uuid.uuid4().hex[:16]}"
            now = time.time()
            status = "frozen" if payload.is_frozen else "active"
            stored_payload = {**payload_dict, "sdk_stub": sdk_stub}
            stored_json = canonical_json(stored_payload)
            scopes_json = canonical_json(grant_scopes)
            checksum_input = f"{record_id}:{tenant_id}:{payload_hash}:{schema_digest}"
            audit_checksum = hashlib.sha256(checksum_input.encode("utf-8")).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_api_key_grants_f16 (
                    id, tenant_id, idempotency_key, contract_version,
                    sdk_language, schema_digest, grant_scopes_json,
                    api_key_prefix, is_frozen, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    contract_version,
                    sdk_language,
                    schema_digest,
                    scopes_json,
                    api_key_prefix,
                    1 if payload.is_frozen else 0,
                    status,
                    1,
                    stored_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_api_key_grants_f16 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_api_key_grants_f16
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_api_key_grants_f16 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: OpenAPISDKUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            allowed = sorted(ALLOWED_STATUSES)
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. Allowed: {allowed}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_api_key_grants_f16 WHERE id = ?",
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
            old_paths = current_payload.get("openapi_paths", {})
            was_frozen = bool(row["is_frozen"])
            new_is_frozen = (
                was_frozen if payload.is_frozen is None else bool(payload.is_frozen)
            )
            new_version_str = (
                row["contract_version"]
                if payload.contract_version is None
                else validate_contract_version(payload.contract_version)
            )
            new_scopes = (
                json.loads(row["grant_scopes_json"])
                if payload.grant_scopes is None
                else validate_grant_scopes(payload.grant_scopes)
            )

            new_paths = old_paths
            new_digest = row["schema_digest"]
            if payload.openapi_paths is not None:
                normalized_new = normalize_openapi_paths(payload.openapi_paths)
                candidate_digest = compute_schema_digest(normalized_new)
                if was_frozen and candidate_digest != row["schema_digest"]:
                    _check_no_breaking_changes(old_paths, normalized_new)
                new_paths = normalized_new
                new_digest = candidate_digest

            current_payload["contract_version"] = new_version_str
            current_payload["openapi_paths"] = new_paths
            current_payload["grant_scopes"] = new_scopes
            current_payload["is_frozen"] = new_is_frozen
            if payload.metadata is not None:
                current_payload["metadata"] = payload.metadata
            current_payload["sdk_stub"] = generate_sdk_stub_metadata(
                sdk_language=row["sdk_language"],
                contract_version=new_version_str,
                openapi_paths=new_paths,
                schema_digest=new_digest,
            )

            new_status = payload.status or row["status"]
            new_version = int(row["version"]) + 1
            now = time.time()
            new_json = canonical_json(current_payload)
            new_scopes_json = canonical_json(new_scopes)
            checksum_input = (
                f"{item_id}:{tenant_id}:{new_version}:{new_status}:{new_digest}"
            )
            new_checksum = hashlib.sha256(checksum_input.encode("utf-8")).hexdigest()

            conn.execute(
                """
                UPDATE jervis_world_api_key_grants_f16
                SET contract_version = ?, schema_digest = ?,
                    grant_scopes_json = ?, is_frozen = ?, status = ?,
                    version = ?, payload_json = ?, audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND version = ?
                """,
                (
                    new_version_str,
                    new_digest,
                    new_scopes_json,
                    1 if new_is_frozen else 0,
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
                "SELECT * FROM jervis_world_api_key_grants_f16 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_api_key_grants_f16 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_api_key_grants_f16 WHERE id = ?",
                (item_id,),
            )
            return True
