"""R38-F26: R25 Branded Email Edge & Inbound Reply Pipe.

Implements branded outbound/inbound email edge processing with email address
validation, HMAC-SHA256 DKIM signing and reply-token signing/verification
using constant-time ``hmac.compare_digest``, MTA-STS policy mode enforcement,
and < 120ms enqueue SLA tracking.
"""

from __future__ import annotations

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

EVENT_TYPE_F26 = "com.kestrel.r38.r25_branded_email_edge_inbound_reply_pipe.v1"
MAX_ENQUEUE_LATENCY_MS = 120.0
ALLOWED_DIRECTIONS = frozenset({"outbound", "inbound"})
ALLOWED_MTA_STS_MODES = frozenset({"enforce", "testing"})
ALLOWED_STATUSES = frozenset(
    {"queued", "sent", "delivered", "replied", "bounced", "failed", "archived"}
)


class EmailEdgeCreateRequest(BaseModel):
    """Create request to sign, enqueue, and log an email edge delivery."""

    direction: str = Field(default="outbound", min_length=1, max_length=32)
    sender_address: str = Field(..., min_length=3, max_length=254)
    recipient_address: str = Field(..., min_length=3, max_length=254)
    subject: str = Field(..., min_length=1, max_length=300)
    dkim_domain: str | None = Field(default=None, min_length=1, max_length=253)
    mta_sts_mode: str = Field(default="enforce", min_length=1, max_length=32)
    body_text: str = Field(default="", max_length=20_000)
    reply_token: str | None = Field(default=None, max_length=512)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EmailEdgeUpdateRequest(BaseModel):
    """Optimistic-lock status, MTA-STS mode, or metadata update."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    mta_sts_mode: str | None = Field(default=None, min_length=1, max_length=32)
    metadata: dict[str, Any] | None = None


def validate_email_address(address: str, *, field_name: str = "email") -> str:
    """Validate that an email address contains ``@`` and a domain with ``.``."""
    cleaned = address.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise Batch01ValidationError(
            f"Invalid {field_name}: '{address}' must not contain whitespace."
        )
    if cleaned.count("@") != 1:
        raise Batch01ValidationError(
            f"Invalid {field_name}: '{address}' must contain exactly one '@'."
        )
    local_part, domain = cleaned.split("@", 1)
    if not local_part or not domain or "." not in domain:
        raise Batch01ValidationError(
            f"Invalid {field_name}: '{address}' must have a domain with '.'."
        )
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        raise Batch01ValidationError(
            f"Invalid {field_name}: '{address}' has a malformed domain."
        )
    return cleaned.lower()


def _validate_secret(signing_secret: str) -> str:
    if not signing_secret or len(signing_secret.strip()) < 32:
        raise Batch01ValidationError("Signing secret must be at least 32 characters.")
    return signing_secret.strip()


def compute_dkim_signature(
    *,
    signing_secret: str,
    dkim_domain: str,
    sender_address: str,
    recipient_address: str,
    subject: str,
    body_hash: str,
) -> str:
    """Compute a deterministic HMAC-SHA256 DKIM signature hex digest."""
    secret = _validate_secret(signing_secret)
    canonical = (
        f"v=1;a=hmac-sha256;d={dkim_domain};"
        f"from={sender_address};to={recipient_address};"
        f"subj={subject};bh={body_hash}"
    )
    return hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_dkim_signature(
    *,
    signing_secret: str,
    signature: str,
    dkim_domain: str,
    sender_address: str,
    recipient_address: str,
    subject: str,
    body_hash: str,
) -> bool:
    """Constant-time verification of an HMAC-SHA256 DKIM signature."""
    if not signature:
        return False
    expected = compute_dkim_signature(
        signing_secret=signing_secret,
        dkim_domain=dkim_domain,
        sender_address=sender_address,
        recipient_address=recipient_address,
        subject=subject,
        body_hash=body_hash,
    )
    return hmac.compare_digest(expected, signature)


def compute_reply_token(
    *,
    signing_secret: str,
    tenant_id: str,
    record_id: str,
    sender_address: str,
    recipient_address: str,
) -> str:
    """Generate an HMAC-SHA256 signed reply token bound to record & tenant."""
    secret = _validate_secret(signing_secret)
    message = f"{tenant_id}:{record_id}:{sender_address}:{recipient_address}"
    mac = hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"rpl_{record_id}.{mac}"


def verify_reply_token(
    *,
    signing_secret: str,
    token: str,
    tenant_id: str,
    record_id: str,
    sender_address: str,
    recipient_address: str,
) -> bool:
    """Verify a signed reply token using constant-time comparison."""
    if not token or "." not in token:
        return False
    expected = compute_reply_token(
        signing_secret=signing_secret,
        tenant_id=tenant_id,
        record_id=record_id,
        sender_address=sender_address,
        recipient_address=recipient_address,
    )
    return hmac.compare_digest(expected, token)


class EmailEdgeRepository:
    """SQLite WAL-backed repository for R38-F26 email edge delivery logs."""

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
                CREATE TABLE IF NOT EXISTS
                jervis_world_comms_delivery_log_f26 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    sender_address TEXT NOT NULL,
                    recipient_address TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    dkim_domain TEXT NOT NULL,
                    dkim_signature TEXT NOT NULL,
                    mta_sts_mode TEXT NOT NULL,
                    reply_token TEXT NOT NULL,
                    enqueue_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f26_tenant_updated
                    ON jervis_world_comms_delivery_log_f26
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "direction": row["direction"],
            "sender_address": row["sender_address"],
            "recipient_address": row["recipient_address"],
            "subject": row["subject"],
            "dkim_domain": row["dkim_domain"],
            "dkim_signature": row["dkim_signature"],
            "mta_sts_mode": row["mta_sts_mode"],
            "reply_token": row["reply_token"],
            "enqueue_latency_ms": row["enqueue_latency_ms"],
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
        payload: EmailEdgeCreateRequest,
        signing_secret: str,
    ) -> tuple[dict[str, Any], bool]:
        t0 = time.perf_counter()
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        direction = payload.direction.strip().lower()
        if direction not in ALLOWED_DIRECTIONS:
            raise Batch01ValidationError(
                f"Invalid direction '{payload.direction}'. "
                f"Allowed: {sorted(ALLOWED_DIRECTIONS)}."
            )

        mta_sts_mode = payload.mta_sts_mode.strip().lower()
        if mta_sts_mode not in ALLOWED_MTA_STS_MODES:
            raise Batch01ValidationError(
                f"Invalid mta_sts_mode '{payload.mta_sts_mode}'. "
                f"Allowed: {sorted(ALLOWED_MTA_STS_MODES)}."
            )

        sender = validate_email_address(
            payload.sender_address, field_name="sender_address"
        )
        recipient = validate_email_address(
            payload.recipient_address, field_name="recipient_address"
        )
        dkim_domain = (
            payload.dkim_domain.strip().lower()
            if payload.dkim_domain
            else sender.split("@", 1)[1]
        )
        if "." not in dkim_domain or any(ch.isspace() for ch in dkim_domain):
            raise Batch01ValidationError(f"Invalid dkim_domain '{dkim_domain}'.")

        payload_dict = payload.model_dump()
        payload_hash = hashlib.sha256(
            canonical_json(payload_dict).encode("utf-8")
        ).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f26_{uuid.uuid4().hex[:16]}"
            body_hash = hashlib.sha256(payload.body_text.encode("utf-8")).hexdigest()
            dkim_sig = compute_dkim_signature(
                signing_secret=signing_secret,
                dkim_domain=dkim_domain,
                sender_address=sender,
                recipient_address=recipient,
                subject=payload.subject,
                body_hash=body_hash,
            )
            reply_token = compute_reply_token(
                signing_secret=signing_secret,
                tenant_id=tenant_id,
                record_id=record_id,
                sender_address=sender,
                recipient_address=recipient,
            )
            enqueue_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            sla_met = 1 if enqueue_ms < MAX_ENQUEUE_LATENCY_MS else 0
            status = "queued" if direction == "outbound" else "replied"
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{direction}:{dkim_sig}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()
            stored_payload = canonical_json(
                {
                    "body_hash": body_hash,
                    "metadata": payload.metadata,
                    "supplied_reply_token": payload.reply_token,
                }
            )

            conn.execute(
                """
                INSERT INTO jervis_world_comms_delivery_log_f26 (
                    id, tenant_id, idempotency_key, direction,
                    sender_address, recipient_address, subject,
                    dkim_domain, dkim_signature, mta_sts_mode,
                    reply_token, enqueue_latency_ms, sla_met, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    direction,
                    sender,
                    recipient,
                    payload.subject,
                    dkim_domain,
                    dkim_sig,
                    mta_sts_mode,
                    reply_token,
                    enqueue_ms,
                    sla_met,
                    status,
                    1,
                    stored_payload,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: EmailEdgeUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status is not None:
            new_status = payload.status.strip().lower()
            if new_status not in ALLOWED_STATUSES:
                raise Batch01ValidationError(
                    f"Invalid status '{payload.status}'. "
                    f"Allowed: {sorted(ALLOWED_STATUSES)}."
                )
        else:
            new_status = None

        if payload.mta_sts_mode is not None:
            new_mode = payload.mta_sts_mode.strip().lower()
            if new_mode not in ALLOWED_MTA_STS_MODES:
                raise Batch01ValidationError(
                    f"Invalid mta_sts_mode '{payload.mta_sts_mode}'. "
                    f"Allowed: {sorted(ALLOWED_MTA_STS_MODES)}."
                )
        else:
            new_mode = None

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 WHERE id = ?",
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

            resolved_status = new_status or row["status"]
            resolved_mode = new_mode or row["mta_sts_mode"]
            stored_payload = json.loads(row["payload_json"])
            if payload.metadata is not None:
                stored_payload["metadata"] = payload.metadata
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:"
                f"{resolved_status}:{resolved_mode}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                "UPDATE jervis_world_comms_delivery_log_f26 "
                "SET status = ?, mta_sts_mode = ?, payload_json = ?, "
                "version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    resolved_status,
                    resolved_mode,
                    canonical_json(stored_payload),
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_comms_delivery_log_f26 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_comms_delivery_log_f26 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_comms_delivery_log_f26 WHERE id = ?",
                (item_id,),
            )
            return True
