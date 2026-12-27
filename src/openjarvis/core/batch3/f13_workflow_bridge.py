"""R38-F13: R03 CloudEvents & Durable Workflow Bridge (SQLite WAL Outbox)."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    build_cloudevent,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F13 = "com.kestrel.r38.r03_cloudevents_durable_workflow_bridge.v1"
ENTITY_F13 = "jervis_world_cloudevents_outbox_f13"
TERMINAL_OUTBOX_STATES = frozenset({"DISPATCHED", "DEAD_LETTER"})

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F13} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    outbox_state TEXT NOT NULL,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    hmac_signature TEXT NOT NULL,
    cloudevent_json TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f13_tenant_updated
    ON {ENTITY_F13} (tenant_id, updated_at);
"""


def sign_cloudevent(envelope: dict[str, Any] | str, signing_key: str) -> str:
    """Compute HMAC-SHA256 hex signature over canonical JSON CloudEvent envelope."""
    if not signing_key or not signing_key.strip():
        raise Batch01ValidationError("Signing key is required for HMAC-SHA256 signing.")
    message = envelope if isinstance(envelope, str) else canonical_json(envelope)
    return hmac.new(
        signing_key.strip().encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_signature(envelope_json: str, signature: str, signing_key: str) -> bool:
    """Constant-time verification of a CloudEvent HMAC-SHA256 hex signature."""
    if not signing_key or not signing_key.strip() or not signature:
        return False
    expected = hmac.new(
        signing_key.strip().encode("utf-8"),
        envelope_json.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


class WorkflowBridgeCreateRequest(BaseModel):
    """Enqueue a CloudEvents 1.0 message into the durable workflow outbox."""

    model_config = ConfigDict(extra="forbid")

    workflow_id: str = Field(min_length=1, max_length=256)
    event_type: str = Field(default=EVENT_TYPE_F13, min_length=1, max_length=256)
    source_uri: str = Field(
        default="/api/v2/jervis_world/r03-cloudevents-durable-workflow-bridge",
        min_length=1,
        max_length=512,
    )
    max_attempts: int = Field(default=3, ge=1, le=20)
    data: dict[str, Any] = Field(default_factory=dict)
    allow_degraded_enqueue: bool = True


class WorkflowBridgeUpdateRequest(BaseModel):
    """Optimistic-lock transition for a durable workflow outbox record."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    outbox_state: Optional[Literal["PENDING", "DISPATCHED", "DEAD_LETTER"]] = None
    status: Optional[str] = Field(default=None, min_length=1, max_length=64)
    record_failure: bool = False


class WorkflowBridgePollRequest(BaseModel):
    """Poll pending outbox entries for the authenticated tenant."""

    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=10, ge=1, le=100)
    outcome: Literal["success", "failure"] = "success"
    item_ids: Optional[list[str]] = None


class WorkflowBridgeRepository:
    """Thread-safe SQLite WAL repository for R38-F13 transactional outbox."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        rate_limiter: AdaptiveTokenBucketLimiter | None = None,
        circuit_breaker: SlidingWindowCircuitBreaker | None = None,
    ) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self.breaker = circuit_breaker or SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
        )
        self.limiter = rate_limiter or AdaptiveTokenBucketLimiter(
            capacity=60.0,
            refill_per_second=2.0,
        )
        self._degraded_tenants: set[str] = set()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._lock:
            return tenant_id in self._degraded_tenants or self.breaker.is_open(
                tenant_id
            )

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: WorkflowBridgeCreateRequest,
        signing_key: str,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        if not signing_key or not signing_key.strip():
            raise Batch01ValidationError(
                "Signing secret is required for outbox signing."
            )

        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F13} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            degraded = self.is_tenant_degraded(tenant_id)
            if degraded and not payload.allow_degraded_enqueue:
                raise Batch01ValidationError(
                    "WORKFLOW_BRIDGE_DEGRADED: enqueue rejected while circuit is open."
                )

            rec_id = f"f13_{uuid.uuid4().hex}"
            envelope = build_cloudevent(
                event_type=payload.event_type,
                source=payload.source_uri,
                tenant_id=tenant_id,
                data={
                    "outbox_id": rec_id,
                    "workflow_id": payload.workflow_id,
                    "payload": payload.data,
                },
            )
            cloudevent_json = canonical_json(envelope)
            hmac_sig = sign_cloudevent(cloudevent_json, signing_key)
            now = time.time()
            outbox_state = "PENDING"
            status = "DEGRADED_QUEUED" if degraded else "PENDING"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload.workflow_id}:{outbox_state}:{hmac_sig}:1"
            )

            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F13}
                    (id, tenant_id, idempotency_key, workflow_id, event_type,
                     source_uri, outbox_state, delivery_attempts, max_attempts,
                     hmac_signature, cloudevent_json, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.workflow_id,
                    payload.event_type,
                    payload.source_uri,
                    outbox_state,
                    payload.max_attempts,
                    hmac_sig,
                    cloudevent_json,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F13} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F13} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F13} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def _apply_transition(
        self,
        existing: sqlite3.Row,
        *,
        tenant_id: str,
        target_state: Optional[str],
        status_override: Optional[str],
        record_failure: bool,
    ) -> dict[str, Any]:
        current_state = str(existing["outbox_state"])
        current_attempts = int(existing["delivery_attempts"])
        max_attempts = int(existing["max_attempts"])
        current_ver = int(existing["version"])
        item_id = str(existing["id"])

        if current_state in TERMINAL_OUTBOX_STATES:
            if record_failure or (
                target_state is not None and target_state != current_state
            ):
                raise Batch01ValidationError(
                    f"Invalid outbox transition from terminal state '{current_state}'."
                )
            next_state = current_state
            next_attempts = current_attempts
            next_status = status_override or str(existing["status"])
        elif record_failure:
            next_attempts = current_attempts + 1
            if next_attempts >= max_attempts:
                next_state = "DEAD_LETTER"
                next_status = status_override or "DEAD_LETTER"
            else:
                next_state = "PENDING"
                next_status = status_override or "RETRY_PENDING"
            self.breaker.record_failure(tenant_id)
            if self.breaker.is_open(tenant_id):
                self._degraded_tenants.add(tenant_id)
        elif target_state == "DISPATCHED":
            next_state = "DISPATCHED"
            next_attempts = current_attempts + 1
            next_status = status_override or "DISPATCHED"
            self.breaker.record_success(tenant_id)
            self._degraded_tenants.discard(tenant_id)
        elif target_state == "DEAD_LETTER":
            next_state = "DEAD_LETTER"
            next_attempts = max(current_attempts, max_attempts)
            next_status = status_override or "DEAD_LETTER"
            self.breaker.record_failure(tenant_id)
            if self.breaker.is_open(tenant_id):
                self._degraded_tenants.add(tenant_id)
        else:
            next_state = "PENDING"
            next_attempts = current_attempts
            next_status = status_override or str(existing["status"])

        next_ver = current_ver + 1
        now = time.time()
        checksum = sha256_hex(
            f"{existing['audit_checksum']}:{next_state}:{next_attempts}:{next_status}:{next_ver}"
        )
        self._conn.execute(
            f"""
            UPDATE {ENTITY_F13}
            SET outbox_state = ?, delivery_attempts = ?, status = ?,
                version = ?, audit_checksum = ?, updated_at = ?
            WHERE id = ? AND tenant_id = ? AND version = ?
            """,
            (
                next_state,
                next_attempts,
                next_status,
                next_ver,
                checksum,
                now,
                item_id,
                tenant_id,
                current_ver,
            ),
        )
        self._conn.commit()
        row = self._conn.execute(
            f"SELECT * FROM {ENTITY_F13} WHERE id = ?",
            (item_id,),
        ).fetchone()
        return dict(row)

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: WorkflowBridgeUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F13} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            return self._apply_transition(
                existing,
                tenant_id=tenant_id,
                target_state=payload.outbox_state,
                status_override=payload.status,
                record_failure=payload.record_failure,
            )

    def poll_pending(
        self,
        *,
        tenant_id: str,
        signing_key: str,
        limit: int = 10,
        outcome: Literal["success", "failure"] = "success",
        item_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Poll PENDING outbox entries for a tenant and advance their delivery state."""
        processed: list[dict[str, Any]] = []
        dispatched = 0
        retried = 0
        dead_lettered = 0
        signature_failures = 0

        with self._lock:
            if item_ids:
                placeholders = ",".join("?" for _ in item_ids)
                rows = self._conn.execute(
                    f"SELECT * FROM {ENTITY_F13} "
                    f"WHERE tenant_id = ? AND outbox_state = 'PENDING' "
                    f"AND id IN ({placeholders}) "
                    "ORDER BY created_at ASC LIMIT ?",
                    (tenant_id, *item_ids, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT * FROM {ENTITY_F13} "
                    "WHERE tenant_id = ? AND outbox_state = 'PENDING' "
                    "ORDER BY created_at ASC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()

            for row in rows:
                sig_valid = verify_signature(
                    str(row["cloudevent_json"]),
                    str(row["hmac_signature"]),
                    signing_key,
                )
                if not sig_valid:
                    signature_failures += 1
                    updated = self._apply_transition(
                        row,
                        tenant_id=tenant_id,
                        target_state="DEAD_LETTER",
                        status_override="SIGNATURE_INVALID",
                        record_failure=False,
                    )
                    dead_lettered += 1
                elif outcome == "failure":
                    updated = self._apply_transition(
                        row,
                        tenant_id=tenant_id,
                        target_state=None,
                        status_override=None,
                        record_failure=True,
                    )
                    if updated["outbox_state"] == "DEAD_LETTER":
                        dead_lettered += 1
                    else:
                        retried += 1
                else:
                    updated = self._apply_transition(
                        row,
                        tenant_id=tenant_id,
                        target_state="DISPATCHED",
                        status_override="DISPATCHED",
                        record_failure=False,
                    )
                    dispatched += 1
                processed.append(updated)

        return {
            "polled": len(processed),
            "dispatched": dispatched,
            "retried": retried,
            "dead_lettered": dead_lettered,
            "signature_failures": signature_failures,
            "items": processed,
        }

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F13} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F13} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
