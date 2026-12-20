"""R38-F57: Ephemeral Virtual Keys & OIDC Exchange."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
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

EVENT_TYPE_F57 = "com.kestrel.r38.ephemeral_virtual_keys_oidc_exchange.v1"
_MAX_JWKS_CACHE_AGE_SECONDS = 900
_ALLOWED_STATUSES = frozenset({"active", "revoked", "expired"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def mint_test_oidc_jwt(subject: str, issuer: str, secret: str) -> str:
    """Mint an HS256-signed OIDC JWT for tests."""
    header = _b64url_encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    payload = _b64url_encode(
        json.dumps({"sub": subject, "iss": issuer}, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    signing_input = f"{header}.{payload}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


class OidcKeyExchangeRequest(BaseModel):
    oidc_jwt: str = Field(..., min_length=1, max_length=8192)
    oidc_issuer: str = Field(..., min_length=1, max_length=256)
    oidc_subject: str = Field(..., min_length=1, max_length=256)
    ttl_seconds: int = Field(default=900, ge=60, le=3600)
    scopes: list[str] = Field(default_factory=lambda: ["inference:read"])
    idp_outage_mode: bool = False
    jwks_cache_age_seconds: int = Field(default=0, ge=0, le=7200)


class VirtualKeyUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class EphemeralVirtualKeyRepository:
    def __init__(
        self,
        db_path: str,
        oidc_verification_secret: str | None = None,
    ) -> None:
        self._db_path = db_path
        self._oidc_verification_secret = (
            oidc_verification_secret
            or os.environ.get("OPENJARVIS_OIDC_SECRET")
            or os.environ.get("OPENJARVIS_SIGNING_SECRET")
            or ""
        )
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
                CREATE TABLE IF NOT EXISTS jervis_world_virtual_keys_f57 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    oidc_subject TEXT NOT NULL,
                    oidc_issuer TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_sha256 TEXT NOT NULL,
                    ttl_seconds INTEGER NOT NULL,
                    expires_at DOUBLE PRECISION NOT NULL,
                    mint_latency_ms DOUBLE PRECISION NOT NULL,
                    jwks_cached_fallback INTEGER NOT NULL DEFAULT 0,
                    jwks_cache_age_seconds INTEGER NOT NULL DEFAULT 0,
                    scopes_json TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f57_tenant_subject
                    ON jervis_world_virtual_keys_f57
                    (tenant_id, oidc_subject, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "oidc_subject": row["oidc_subject"],
            "oidc_issuer": row["oidc_issuer"],
            "key_prefix": row["key_prefix"],
            "key_sha256": row["key_sha256"],
            "ttl_seconds": row["ttl_seconds"],
            "expires_at": row["expires_at"],
            "mint_latency_ms": row["mint_latency_ms"],
            "jwks_cached_fallback": bool(row["jwks_cached_fallback"]),
            "jwks_cache_age_seconds": row["jwks_cache_age_seconds"],
            "scopes": json.loads(row["scopes_json"]),
            "status": row["status"],
            "version": row["version"],
            "payload": json.loads(row["payload_json"]),
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _verify_oidc_jwt(
        self,
        *,
        token: str,
        expected_issuer: str,
        expected_subject: str,
    ) -> None:
        if not self._oidc_verification_secret:
            raise Batch01ValidationError("OIDC verification secret is not configured.")
        parts = token.strip().split(".")
        if len(parts) != 3 or not all(parts):
            raise Batch01ValidationError(
                "Malformed OIDC JWT: expected 3 dot-separated segments."
            )
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_sig = _b64url_encode(
            hmac.new(
                self._oidc_verification_secret.encode("utf-8"),
                signing_input,
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(expected_sig, sig_b64):
            raise Batch01ValidationError("Invalid OIDC JWT signature.")

        try:
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise Batch01ValidationError("Invalid OIDC JWT payload encoding.") from exc
        if not isinstance(claims, dict):
            raise Batch01ValidationError("OIDC JWT payload must be a JSON object.")
        if claims.get("sub") not in (None, expected_subject):
            raise Batch01ValidationError("OIDC JWT subject mismatch.")
        if claims.get("iss") not in (None, expected_issuer):
            raise Batch01ValidationError("OIDC JWT issuer mismatch.")

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: OidcKeyExchangeRequest,
    ) -> tuple[dict[str, Any], bool, str | None]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if (
            payload.idp_outage_mode
            and payload.jwks_cache_age_seconds > _MAX_JWKS_CACHE_AGE_SECONDS
        ):
            raise Batch01ValidationError(
                "Cached JWKS exceeded maximum 900s age during IdP outage."
            )

        self._verify_oidc_jwt(
            token=payload.oidc_jwt,
            expected_issuer=payload.oidc_issuer,
            expected_subject=payload.oidc_subject,
        )

        scopes_json = canonical_json(payload.scopes)
        safe_payload = {
            "oidc_subject": payload.oidc_subject,
            "oidc_issuer": payload.oidc_issuer,
            "ttl_seconds": payload.ttl_seconds,
            "scopes": payload.scopes,
            "idp_outage_mode": payload.idp_outage_mode,
            "jwks_cache_age_seconds": payload.jwks_cache_age_seconds,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False, None

            t0 = time.perf_counter()
            raw_key = f"sk-jarvis-{secrets.token_urlsafe(24)}"
            key_sha256 = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
            key_prefix = raw_key[:14]
            mint_latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)

            record_id = f"f57_{uuid.uuid4().hex[:16]}"
            now = time.time()
            expires_at = now + payload.ttl_seconds
            jwks_fallback = 1 if payload.idp_outage_mode else 0
            degraded = (
                1
                if (self.circuit_breaker.is_open(tenant_id) or payload.idp_outage_mode)
                else 0
            )
            if degraded:
                self._degraded_tenants.add(tenant_id)
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload.oidc_subject}:{key_sha256}".encode(
                    "utf-8"
                )
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_virtual_keys_f57 (
                    id, tenant_id, idempotency_key, oidc_subject, oidc_issuer,
                    key_prefix, key_sha256, ttl_seconds, expires_at,
                    mint_latency_ms, jwks_cached_fallback,
                    jwks_cache_age_seconds, scopes_json, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.oidc_subject,
                    payload.oidc_issuer,
                    key_prefix,
                    key_sha256,
                    payload.ttl_seconds,
                    expires_at,
                    mint_latency_ms,
                    jwks_fallback,
                    payload.jwks_cache_age_seconds,
                    scopes_json,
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
                "SELECT * FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True, raw_key

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get(self, item_id: str, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (item_id,),
            ).fetchone()
        if row is None:
            return None
        if tenant_id is not None and row["tenant_id"] != tenant_id:
            return None
        return self._row_to_dict(row)

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: VirtualKeyUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None or row["tenant_id"] != tenant_id:
                return None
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
                "UPDATE jervis_world_virtual_keys_f57 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_virtual_keys_f57 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None or row["tenant_id"] != tenant_id:
                return None
            conn.execute(
                "DELETE FROM jervis_world_virtual_keys_f57 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return True
