"""R38-F23: R37 Embedded Analytics & Executive Dashboards.

Implements SQLite WAL-backed report schedule management, strict 5-field cron
validation, short-lived HMAC-SHA256 signed embed token minting/verification
(60..900s TTL), and P95 widget render SLA tracking (< 250.0 ms).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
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

EVENT_TYPE_F23 = "com.kestrel.r38.r37_embedded_analytics_executive_dashboards.v1"
WIDGET_RENDER_P95_SLA_MS = 250.0
MIN_TOKEN_TTL_SECONDS = 60
MAX_TOKEN_TTL_SECONDS = 900
DEFAULT_TOKEN_TTL_SECONDS = 300
ALLOWED_STATUSES = frozenset({"active", "paused", "degraded", "archived"})


class ReportScheduleCreateRequest(BaseModel):
    """Create request for an embedded analytics report schedule."""

    dashboard_id: str = Field(..., min_length=2, max_length=120)
    report_title: str = Field(..., min_length=2, max_length=160)
    cron_expression: str = Field(..., min_length=1, max_length=120)
    token_ttl_seconds: int = Field(default=DEFAULT_TOKEN_TTL_SECONDS)
    widget_render_p95_ms: float = Field(default=0.0, ge=0.0)
    status: str = Field(default="active", min_length=2, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReportScheduleUpdateRequest(BaseModel):
    """Optimistic-lock update request for a report schedule."""

    expected_version: int = Field(..., ge=1)
    report_title: str | None = Field(default=None, min_length=2, max_length=160)
    cron_expression: str | None = Field(default=None, min_length=1, max_length=120)
    token_ttl_seconds: int | None = Field(default=None)
    widget_render_p95_ms: float | None = Field(default=None, ge=0.0)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    rotate_token: bool = Field(default=False)
    metadata: dict[str, Any] | None = None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(f"{encoded}{padding}".encode("ascii"))


def validate_cron_expression(cron_expression: str) -> str:
    """Validate that a cron expression has exactly 5 non-empty fields."""
    normalized = " ".join(cron_expression.strip().split())
    fields = normalized.split(" ") if normalized else []
    if len(fields) != 5 or any(not part for part in fields):
        raise Batch01ValidationError(
            "cron_expression must contain exactly 5 space-separated fields."
        )
    return normalized


def validate_token_ttl(token_ttl_seconds: int) -> int:
    """Enforce short-lived embed token TTL bounded to 60..900 seconds."""
    if (
        isinstance(token_ttl_seconds, bool)
        or token_ttl_seconds < MIN_TOKEN_TTL_SECONDS
        or token_ttl_seconds > MAX_TOKEN_TTL_SECONDS
    ):
        raise Batch01ValidationError(
            f"token_ttl_seconds must be between {MIN_TOKEN_TTL_SECONDS} "
            f"and {MAX_TOKEN_TTL_SECONDS}."
        )
    return int(token_ttl_seconds)


def validate_signing_secret(signing_secret: str) -> bytes:
    """Validate HMAC signing secret length (>= 32 chars)."""
    cleaned = signing_secret.strip() if signing_secret else ""
    if len(cleaned) < 32:
        raise Batch01ValidationError("Signing secret must be at least 32 characters.")
    return cleaned.encode("utf-8")


def mint_embed_token(
    *,
    tenant_id: str,
    dashboard_id: str,
    ttl_seconds: int,
    signing_secret: str,
    jti: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Mint a short-lived HMAC-SHA256 signed embed token (header.payload.sig)."""
    bounded_ttl = validate_token_ttl(ttl_seconds)
    secret_bytes = validate_signing_secret(signing_secret)
    issued_at = int(time.time()) if now is None else int(now)
    expires_at = issued_at + bounded_ttl
    token_jti = jti or f"emb_{uuid.uuid4().hex}"

    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "sub": dashboard_id,
        "tid": tenant_id,
        "jti": token_jti,
        "iat": issued_at,
        "exp": expires_at,
        "scope": "embedded_analytics:read",
    }
    header_b64 = _b64url_encode(canonical_json(header).encode("utf-8"))
    payload_b64 = _b64url_encode(canonical_json(claims).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_bytes = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig_bytes)
    return {
        "token": f"{header_b64}.{payload_b64}.{sig_b64}",
        "jti": token_jti,
        "signature": sig_b64,
        "iat": issued_at,
        "exp": expires_at,
        "ttl_seconds": bounded_ttl,
    }


def verify_embed_token(
    token: str,
    *,
    signing_secret: str,
    expected_tenant_id: str | None = None,
    expected_dashboard_id: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify an HMAC-SHA256 signed embed token using constant-time comparison."""
    secret_bytes = validate_signing_secret(signing_secret)
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise Batch01ValidationError("Malformed embed token structure.")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig_bytes = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    expected_sig_b64 = _b64url_encode(expected_sig_bytes)
    if not hmac.compare_digest(expected_sig_b64, sig_b64):
        raise Batch01ValidationError("Invalid embed token signature.")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise Batch01ValidationError("Invalid embed token encoding.") from exc

    if header.get("alg") != "HS256":
        raise Batch01ValidationError("Unsupported embed token algorithm.")

    current_ts = int(time.time()) if now is None else int(now)
    exp = claims.get("exp")
    if not isinstance(exp, int) or exp < current_ts:
        raise Batch01ValidationError("Embed token has expired.")

    if expected_tenant_id is not None and claims.get("tid") != expected_tenant_id:
        raise Batch01ValidationError("Embed token tenant mismatch.")
    if expected_dashboard_id is not None and claims.get("sub") != expected_dashboard_id:
        raise Batch01ValidationError("Embed token dashboard mismatch.")
    return claims


def evaluate_widget_sla(widget_render_p95_ms: float) -> bool:
    """Return True when embedded widget P95 render time is strictly under 250ms."""
    return float(widget_render_p95_ms) < WIDGET_RENDER_P95_SLA_MS


class EmbeddedAnalyticsRepository:
    """SQLite WAL-backed repository for R38-F23 report schedules & embed tokens."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_report_schedules_f23 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    dashboard_id TEXT NOT NULL,
                    report_title TEXT NOT NULL,
                    cron_expression TEXT NOT NULL,
                    embed_token_jti TEXT NOT NULL,
                    embed_token_signature TEXT NOT NULL,
                    token_ttl_seconds INTEGER NOT NULL DEFAULT 300,
                    widget_render_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f23_tenant_updated
                    ON jervis_world_report_schedules_f23 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "dashboard_id": row["dashboard_id"],
            "report_title": row["report_title"],
            "cron_expression": row["cron_expression"],
            "embed_token_jti": row["embed_token_jti"],
            "embed_token_signature": row["embed_token_signature"],
            "token_ttl_seconds": int(row["token_ttl_seconds"]),
            "widget_render_p95_ms": float(row["widget_render_p95_ms"]),
            "sla_met": bool(row["sla_met"]),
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
        payload: ReportScheduleCreateRequest,
        signing_secret: str,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        cron_expr = validate_cron_expression(payload.cron_expression)
        ttl_seconds = validate_token_ttl(payload.token_ttl_seconds)
        if payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )

        payload_dict = payload.model_dump()
        payload_dict["cron_expression"] = cron_expr
        payload_dict["token_ttl_seconds"] = ttl_seconds
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            minted = mint_embed_token(
                tenant_id=tenant_id,
                dashboard_id=payload.dashboard_id,
                ttl_seconds=ttl_seconds,
                signing_secret=signing_secret,
            )
            sla_met = evaluate_widget_sla(payload.widget_render_p95_ms)
            record_id = f"f23_{uuid.uuid4().hex[:16]}"
            now = time.time()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if not sla_met:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            effective_status = (
                payload.status if sla_met or payload.status == "paused" else "degraded"
            )
            audit_checksum = hashlib.sha256(
                (
                    f"{record_id}:{tenant_id}:{payload_hash}:"
                    f"{minted['jti']}:{int(sla_met)}"
                ).encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_report_schedules_f23 (
                    id, tenant_id, idempotency_key, dashboard_id, report_title,
                    cron_expression, embed_token_jti, embed_token_signature,
                    token_ttl_seconds, widget_render_p95_ms, sla_met, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.dashboard_id,
                    payload.report_title,
                    cron_expr,
                    minted["jti"],
                    minted["signature"],
                    ttl_seconds,
                    float(payload.widget_render_p95_ms),
                    1 if sla_met else 0,
                    effective_status,
                    1,
                    canonical_json(payload.metadata),
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            item = self._row_to_dict(row)
            item["embed_token"] = minted["token"]
            item["embed_token_exp"] = minted["exp"]
            return item, True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ReportScheduleUpdateRequest,
        signing_secret: str,
    ) -> dict[str, Any] | None:
        if payload.status is not None and payload.status not in ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_STATUSES)}."
            )
        new_cron_opt = (
            validate_cron_expression(payload.cron_expression)
            if payload.cron_expression is not None
            else None
        )
        new_ttl_opt = (
            validate_token_ttl(payload.token_ttl_seconds)
            if payload.token_ttl_seconds is not None
            else None
        )

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 WHERE id = ?",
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

            new_title = payload.report_title or row["report_title"]
            new_cron = new_cron_opt or row["cron_expression"]
            new_ttl = (
                new_ttl_opt
                if new_ttl_opt is not None
                else int(row["token_ttl_seconds"])
            )
            new_p95 = (
                float(payload.widget_render_p95_ms)
                if payload.widget_render_p95_ms is not None
                else float(row["widget_render_p95_ms"])
            )
            sla_met = evaluate_widget_sla(new_p95)
            new_status = payload.status or (row["status"] if sla_met else "degraded")
            new_meta = (
                canonical_json(payload.metadata)
                if payload.metadata is not None
                else row["payload_json"]
            )

            minted: dict[str, Any] | None = None
            new_jti = row["embed_token_jti"]
            new_sig = row["embed_token_signature"]
            if payload.rotate_token or new_ttl_opt is not None:
                minted = mint_embed_token(
                    tenant_id=tenant_id,
                    dashboard_id=row["dashboard_id"],
                    ttl_seconds=new_ttl,
                    signing_secret=signing_secret,
                )
                new_jti = minted["jti"]
                new_sig = minted["signature"]

            if not sla_met:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                (
                    f"{item_id}:{tenant_id}:{new_version}:{new_cron}:"
                    f"{new_jti}:{int(sla_met)}"
                ).encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_report_schedules_f23 "
                "SET report_title = ?, cron_expression = ?, "
                "embed_token_jti = ?, embed_token_signature = ?, "
                "token_ttl_seconds = ?, widget_render_p95_ms = ?, "
                "sla_met = ?, status = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    new_title,
                    new_cron,
                    new_jti,
                    new_sig,
                    new_ttl,
                    new_p95,
                    1 if sla_met else 0,
                    new_status,
                    new_version,
                    new_meta,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_report_schedules_f23 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            item = self._row_to_dict(updated)
            if minted is not None:
                item["embed_token"] = minted["token"]
                item["embed_token_exp"] = minted["exp"]
            return item

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_report_schedules_f23 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_report_schedules_f23 WHERE id = ?",
                (item_id,),
            )
            return True
