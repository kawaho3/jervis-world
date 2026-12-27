"""R38-F58: Provider Circuit Breaker & Auto-Failover."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    canonical_json,
)
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    database_for,
)

EVENT_TYPE_F58 = "com.kestrel.r38.provider_circuit_breaker_auto_failover.v1"
_PROBE_SECONDS = 15
_ERROR_RATE_THRESHOLD_PCT = 5.0
_EWMA_TTFT_THRESHOLD_MS = 2000.0
_EWMA_ALPHA = 0.3
_ALLOWED_STATUSES = frozenset({"healthy", "failed_over", "archived"})


class ProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    provider: str = Field(min_length=1, max_length=64)


class ProviderFailoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    primary_provider: str = Field(..., min_length=1, max_length=64)
    fallback_provider: str = Field(..., min_length=1, max_length=64)
    observed_ttft_ms: float = Field(..., ge=0.0)
    probe_token: SecretStr | None = Field(default=None, min_length=43, max_length=43)
    prior_ewma_ttft_ms: float = Field(default=300.0, ge=0.0)
    error_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    http_status_code: int = Field(default=200, ge=100, le=599)
    required_context_tokens: int = Field(default=8192, ge=1, le=2_000_000)
    fallback_context_window: int = Field(default=128_000, ge=1, le=2_000_000)


class ProviderFailoverUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class ProviderCircuitFailoverRepository:
    def __init__(self, db_path: RepositoryDatabase | str) -> None:
        self._db = database_for(db_path)
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self._init_schema()

    def is_degraded(self, tenant_id: str) -> bool:
        with self._db.transaction() as conn:
            return (
                conn.execute(
                    "SELECT 1 FROM jw_f58_breakers WHERE tenant_id=? "
                    "AND blocked_until>0",
                    (tenant_id,),
                ).fetchone()
                is not None
            )

    def claim_probe(self, tenant_id: str, provider: str) -> dict[str, Any]:
        """Lease one bounded half-open attempt across all workers for this pair."""
        provider = provider.strip().lower()
        with self._db.transaction(f"f58:{tenant_id}") as conn:
            now = time.time()
            row = conn.execute(
                "SELECT blocked_until FROM jw_f58_breakers "
                "WHERE tenant_id=? AND provider=?",
                (tenant_id, provider),
            ).fetchone()
            if not row or not 0 < row["blocked_until"] <= now:
                raise Batch01ConflictError("Provider is not eligible for a probe")
            token = secrets.token_urlsafe(32)
            expiry = now + _PROBE_SECONDS
            acquired = conn.execute(
                "INSERT INTO jw_f58_probes (tenant_id,provider,token_hash,expires_at) "
                "VALUES (?,?,?,?) ON CONFLICT(tenant_id,provider) DO UPDATE SET "
                "token_hash=excluded.token_hash, expires_at=excluded.expires_at "
                "WHERE jw_f58_probes.expires_at<=?",
                (
                    tenant_id,
                    provider,
                    hashlib.sha256(token.encode()).hexdigest(),
                    expiry,
                    now,
                ),
            )
            if acquired.rowcount != 1:
                raise Batch01ConflictError("Probe already in progress")
            return {"provider": provider, "probe_token": token, "expires_at": expiry}

    def _init_schema(self) -> None:
        with self._db.transaction("platform:schema") as conn:
            conn.execute("""
CREATE TABLE IF NOT EXISTS jw_f58_probes (
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (tenant_id, provider)
);
""")
            conn.execute("""
CREATE TABLE IF NOT EXISTS jw_f58_breakers (
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    ewma DOUBLE PRECISION NOT NULL,
    blocked_until DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (tenant_id, provider)
);
""")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jervis_world_provider_failover_f58 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    primary_provider TEXT NOT NULL,
                    fallback_provider TEXT NOT NULL,
                    ewma_ttft_ms DOUBLE PRECISION NOT NULL,
                    error_rate_pct DOUBLE PRECISION NOT NULL,
                    http_status_code INTEGER NOT NULL,
                    required_context_tokens INTEGER NOT NULL,
                    fallback_context_window INTEGER NOT NULL,
                    active_provider TEXT NOT NULL,
                    failover_triggered INTEGER NOT NULL,
                    failover_switch_ms DOUBLE PRECISION NOT NULL,
                    breaker_state TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f58_tenant_provider
                    ON jervis_world_provider_failover_f58
                    (tenant_id, primary_provider, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "primary_provider": row["primary_provider"],
            "fallback_provider": row["fallback_provider"],
            "ewma_ttft_ms": row["ewma_ttft_ms"],
            "error_rate_pct": row["error_rate_pct"],
            "http_status_code": row["http_status_code"],
            "required_context_tokens": row["required_context_tokens"],
            "fallback_context_window": row["fallback_context_window"],
            "active_provider": row["active_provider"],
            "failover_triggered": bool(row["failover_triggered"]),
            "failover_switch_ms": row["failover_switch_ms"],
            "breaker_state": row["breaker_state"],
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
        payload: ProviderFailoverRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        primary = payload.primary_provider.strip().lower()
        fallback = payload.fallback_provider.strip().lower()
        if not primary or not fallback:
            raise Batch01ValidationError(
                "primary_provider and fallback_provider must not be empty."
            )
        if primary == fallback:
            raise Batch01ValidationError(
                "primary_provider and fallback_provider must be distinct."
            )
        if payload.fallback_context_window < payload.required_context_tokens:
            raise Batch01ValidationError(
                "Context mismatch: fallback_context_window below "
                "required_context_tokens"
            )

        ewma_ttft_ms = round(
            _EWMA_ALPHA * payload.observed_ttft_ms
            + (1.0 - _EWMA_ALPHA) * payload.prior_ewma_ttft_ms,
            2,
        )
        safe_payload = {
            "primary_provider": primary,
            "fallback_provider": fallback,
            "observed_ttft_ms": payload.observed_ttft_ms,
            "prior_ewma_ttft_ms": payload.prior_ewma_ttft_ms,
            "ewma_ttft_ms": ewma_ttft_ms,
            "error_rate_pct": payload.error_rate_pct,
            "http_status_code": payload.http_status_code,
            "required_context_tokens": payload.required_context_tokens,
            "fallback_context_window": payload.fallback_context_window,
        }
        probe_hash = None
        if payload.probe_token is not None:
            probe_hash = hashlib.sha256(
                payload.probe_token.get_secret_value().encode()
            ).hexdigest()
        request_data = dict(safe_payload)
        if probe_hash is not None:
            request_data["probe_hash"] = probe_hash
        payload_hash = hashlib.sha256(canonical_json(request_data).encode()).hexdigest()

        with self._db.transaction(f"f58:{tenant_id}") as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            # Read the previous observation only after replay detection.
            # A stale caller-supplied prior must never close a peer's breaker.
            snapshot = conn.execute(
                "SELECT ewma, blocked_until FROM jw_f58_breakers "
                "WHERE tenant_id=? AND provider=?",
                (tenant_id, primary),
            ).fetchone()
            now = time.time()
            until = 0.0
            if snapshot is not None:
                until = float(snapshot["blocked_until"])
                ewma_ttft_ms = round(
                    _EWMA_ALPHA * payload.observed_ttft_ms
                    + (1 - _EWMA_ALPHA) * float(snapshot["ewma"]),
                    2,
                )
            failed = (
                payload.http_status_code == 429
                or payload.http_status_code >= 500
                or payload.error_rate_pct >= _ERROR_RATE_THRESHOLD_PCT
                or ewma_ttft_ms > _EWMA_TTFT_THRESHOLD_MS
            )
            if probe_hash is not None:
                claimed = conn.execute(
                    "DELETE FROM jw_f58_probes WHERE tenant_id=? AND provider=? "
                    "AND token_hash=? AND expires_at>?",
                    (tenant_id, primary, probe_hash, now),
                )
                if claimed.rowcount != 1 or not 0 < until <= now:
                    raise Batch01ConflictError("Invalid or expired probe")
                failed = failed or not 200 <= payload.http_status_code < 300
                if not failed:
                    until = 0.0
            if failed:
                conn.execute(
                    "DELETE FROM jw_f58_probes WHERE tenant_id=? AND provider=?",
                    (tenant_id, primary),
                )
                until = now + 30.0
            # Expiry permits a probe. Only its successful result restores traffic.
            should_failover = until > 0
            conn.execute(
                "INSERT INTO jw_f58_breakers (tenant_id,provider,ewma,blocked_until) "
                "VALUES (?,?,?,?) ON CONFLICT(tenant_id,provider) DO UPDATE SET "
                "ewma=excluded.ewma, blocked_until=excluded.blocked_until",
                (tenant_id, primary, ewma_ttft_ms, until if should_failover else 0.0),
            )
            safe_payload["ewma_ttft_ms"] = ewma_ttft_ms
            payload_json = canonical_json(safe_payload)
            switch_start = time.perf_counter()
            if should_failover:
                breaker_state = "open"
                failover_triggered = 1
                active_provider = fallback
                status = "failed_over"
            else:
                breaker_state = "closed"
                failover_triggered = 0
                active_provider = primary
                status = "healthy"
            failover_switch_ms = round((time.perf_counter() - switch_start) * 1000.0, 4)

            record_id = f"f58_{uuid.uuid4().hex[:16]}"
            degraded = int(should_failover)
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{primary}:{fallback}:"
                f"{active_provider}:{breaker_state}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_provider_failover_f58 (
                    id, tenant_id, idempotency_key, primary_provider,
                    fallback_provider, ewma_ttft_ms, error_rate_pct,
                    http_status_code, required_context_tokens,
                    fallback_context_window, active_provider,
                    failover_triggered, failover_switch_ms, breaker_state,
                    status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    primary,
                    fallback,
                    ewma_ttft_ms,
                    payload.error_rate_pct,
                    payload.http_status_code,
                    payload.required_context_tokens,
                    payload.fallback_context_window,
                    active_provider,
                    failover_triggered,
                    failover_switch_ms,
                    breaker_state,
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
                "SELECT * FROM jervis_world_provider_failover_f58 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(
        self,
        item_id: str,
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._db.transaction() as conn:
            if tenant_id is None:
                row = conn.execute(
                    "SELECT * FROM jervis_world_provider_failover_f58 WHERE id = ?",
                    (item_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM jervis_world_provider_failover_f58 "
                    "WHERE id = ? AND tenant_id = ?",
                    (item_id, tenant_id),
                ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: ProviderFailoverUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._db.transaction(f"f58:{tenant_id}") as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if row is None:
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
                "UPDATE jervis_world_provider_failover_f58 "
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
                "SELECT * FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool:
        with self._db.transaction(f"f58:{tenant_id}") as conn:
            cursor = conn.execute(
                "DELETE FROM jervis_world_provider_failover_f58 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return cursor.rowcount > 0
