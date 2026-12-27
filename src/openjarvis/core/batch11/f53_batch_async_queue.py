"""R38-F53: Batch Async Queue — 50% Cost Saver.

Encrypts staged batch job payloads with AES-256-GCM (key derived via SHA-256
from tenant ID and signing secret), applies a 50% cost discount for eligible
batch providers when urgency is not immediate and SLA >= 30 minutes, and
auto-promotes urgent or tight-SLA jobs to synchronous execution.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from openjarvis.core.platform_auth import (
    load_validated_signing_secret,
    resolve_platform_db_path,
    sign_hmac_sha256,
)

FEATURE_ID = "R38-F53"
FEATURE_NAME = "Batch Async Queue — 50% Cost Saver"
EVENT_TYPE_F53 = "com.kestrel.r38.batch_async_queue_cost_saver.v1"
EVENT_SOURCE_F53 = "urn:jervis-world:r38:f53:batch-async-queue"
TABLE_NAME = "jervis_world_batch_jobs_f53"

BATCH_ELIGIBLE_PROVIDERS: frozenset[str] = frozenset(
    {"openai_batch", "azure_batch", "vllm_batch"}
)
MIN_BATCH_SLA_MINUTES = 30
BATCH_DISCOUNT_MULTIPLIER = 0.5
BATCH_SAVINGS_PCT = 50.0
_GCM_NONCE_BYTES = 12
_MAX_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap

_ALLOWED_URGENCY: frozenset[str] = frozenset(
    {"immediate", "normal", "low", "background", "batch"}
)
_ALLOWED_STATUS: frozenset[str] = frozenset(
    {
        "queued_batch",
        "queued_sync",
        "promoted_sync",
        "running",
        "completed",
        "failed",
        "cancelled",
    }
)

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    urgency TEXT NOT NULL,
    sla_minutes INTEGER NOT NULL,
    sync_cost_usd DOUBLE PRECISION NOT NULL,
    effective_cost_usd DOUBLE PRECISION NOT NULL,
    savings_pct DOUBLE PRECISION NOT NULL,
    auto_promoted_sync INTEGER NOT NULL DEFAULT 0,
    encrypted_payload_b64 TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f53_tenant_created
    ON {TABLE_NAME} (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_f53_tenant_status
    ON {TABLE_NAME} (tenant_id, status);
"""


class BatchQueueError(Exception):
    """Typed domain error mapped cleanly to HTTP status codes."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class PricingDecision:
    """Computed routing and discount decision for a batch job."""

    provider: str
    urgency: str
    sla_minutes: int
    sync_cost_usd: float
    effective_cost_usd: float
    savings_pct: float
    auto_promoted_sync: bool
    status: str


def _canonical_json(data: Mapping[str, Any]) -> str:
    """Serialize mapping deterministically for hashing and signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def derive_tenant_aes_key(tenant_id: str, signing_secret: str) -> bytes:
    """Derive a 256-bit AES-GCM key via SHA-256 from tenant and secret."""
    if not tenant_id:
        raise ValueError("tenant_id must be non-empty for key derivation.")
    secret = load_validated_signing_secret(signing_secret)
    material = f"{tenant_id}:{secret}".encode("utf-8")
    return hashlib.sha256(material).digest()


def _associated_data(tenant_id: str) -> bytes:
    """Bind ciphertext to tenant and feature identifier via GCM AAD."""
    return f"{tenant_id}:{FEATURE_ID}".encode("utf-8")


def encrypt_batch_payload(
    payload: Mapping[str, Any] | str | bytes,
    *,
    tenant_id: str,
    signing_secret: str,
) -> tuple[str, str]:
    """Encrypt payload with AES-256-GCM and return (b64_blob, sha256_hex)."""
    if isinstance(payload, bytes):
        plaintext = payload
    elif isinstance(payload, str):
        plaintext = payload.encode("utf-8")
    else:
        plaintext = _canonical_json(payload).encode("utf-8")

    if len(plaintext) > _MAX_PAYLOAD_BYTES:
        raise BatchQueueError(
            413,
            "PAYLOAD_TOO_LARGE",
            f"Batch payload exceeds {_MAX_PAYLOAD_BYTES} bytes.",
        )

    key = derive_tenant_aes_key(tenant_id, signing_secret)
    nonce = os.urandom(_GCM_NONCE_BYTES)
    cipher = AESGCM(key)
    ciphertext = cipher.encrypt(nonce, plaintext, _associated_data(tenant_id))
    blob_b64 = base64.b64encode(nonce + ciphertext).decode("ascii")
    digest = hashlib.sha256(plaintext).hexdigest()
    return blob_b64, digest


def decrypt_batch_payload(
    encrypted_payload_b64: str,
    *,
    tenant_id: str,
    signing_secret: str,
) -> bytes:
    """Decrypt and authenticate an AES-256-GCM encrypted payload blob."""
    try:
        raw = base64.b64decode(encrypted_payload_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise BatchQueueError(
            500,
            "CORRUPT_CIPHERTEXT",
            "Stored encrypted payload is not valid base64.",
        ) from exc

    if len(raw) <= _GCM_NONCE_BYTES:
        raise BatchQueueError(
            500,
            "CORRUPT_CIPHERTEXT",
            "Stored encrypted payload is truncated.",
        )

    nonce = raw[:_GCM_NONCE_BYTES]
    ciphertext = raw[_GCM_NONCE_BYTES:]
    key = derive_tenant_aes_key(tenant_id, signing_secret)
    cipher = AESGCM(key)
    try:
        return cipher.decrypt(nonce, ciphertext, _associated_data(tenant_id))
    except InvalidTag as exc:
        raise BatchQueueError(
            403,
            "DECRYPTION_FAILED",
            "Payload authentication tag verification failed.",
        ) from exc


def evaluate_batch_pricing(
    *,
    provider: str,
    urgency: str,
    sla_minutes: int,
    sync_cost_usd: float,
) -> PricingDecision:
    """Determine batch discount eligibility or immediate sync promotion."""
    norm_provider = provider.strip().lower()
    if not norm_provider:
        raise BatchQueueError(400, "INVALID_PROVIDER", "provider is required.")

    norm_urgency = urgency.strip().lower()
    if norm_urgency not in _ALLOWED_URGENCY:
        allowed = ", ".join(sorted(_ALLOWED_URGENCY))
        raise BatchQueueError(
            400,
            "INVALID_URGENCY",
            f"urgency must be one of: {allowed}.",
        )

    if isinstance(sla_minutes, bool) or not isinstance(sla_minutes, int):
        raise BatchQueueError(400, "INVALID_SLA", "sla_minutes must be an integer.")
    if sla_minutes < 0:
        raise BatchQueueError(400, "INVALID_SLA", "sla_minutes must be non-negative.")

    if isinstance(sync_cost_usd, bool) or sync_cost_usd < 0:
        raise BatchQueueError(
            400, "INVALID_COST", "sync_cost_usd must be non-negative."
        )
    base_cost = round(float(sync_cost_usd), 6)

    if norm_urgency == "immediate" or sla_minutes < MIN_BATCH_SLA_MINUTES:
        return PricingDecision(
            provider=norm_provider,
            urgency=norm_urgency,
            sla_minutes=sla_minutes,
            sync_cost_usd=base_cost,
            effective_cost_usd=base_cost,
            savings_pct=0.0,
            auto_promoted_sync=True,
            status="promoted_sync",
        )

    if norm_provider in BATCH_ELIGIBLE_PROVIDERS:
        effective = round(base_cost * BATCH_DISCOUNT_MULTIPLIER, 6)
        return PricingDecision(
            provider=norm_provider,
            urgency=norm_urgency,
            sla_minutes=sla_minutes,
            sync_cost_usd=base_cost,
            effective_cost_usd=effective,
            savings_pct=BATCH_SAVINGS_PCT,
            auto_promoted_sync=False,
            status="queued_batch",
        )

    return PricingDecision(
        provider=norm_provider,
        urgency=norm_urgency,
        sla_minutes=sla_minutes,
        sync_cost_usd=base_cost,
        effective_cost_usd=base_cost,
        savings_pct=0.0,
        auto_promoted_sync=False,
        status="queued_sync",
    )


def compute_audit_checksum(record: Mapping[str, Any], signing_secret: str) -> str:
    """Compute HMAC-SHA256 integrity checksum for a persisted job row."""
    canonical = _canonical_json(
        {
            "id": record["id"],
            "tenant_id": record["tenant_id"],
            "idempotency_key": record["idempotency_key"],
            "provider": record["provider"],
            "urgency": record["urgency"],
            "sla_minutes": int(record["sla_minutes"]),
            "sync_cost_usd": float(record["sync_cost_usd"]),
            "effective_cost_usd": float(record["effective_cost_usd"]),
            "savings_pct": float(record["savings_pct"]),
            "auto_promoted_sync": int(record["auto_promoted_sync"]),
            "status": record["status"],
            "version": int(record["version"]),
            "payload_hash": record["payload_hash"],
            "degraded_fallback_used": int(record["degraded_fallback_used"]),
        }
    )
    return sign_hmac_sha256(canonical, signing_secret)


def build_cloud_event(
    *,
    item: Mapping[str, Any],
    action: str,
    actor_id: str,
) -> dict[str, Any]:
    """Build a CloudEvents 1.0 envelope for R38-F53 state changes."""
    now_iso = datetime.now(timezone.utc).isoformat()
    return {
        "specversion": "1.0",
        "id": f"evt_{uuid.uuid4().hex}",
        "type": EVENT_TYPE_F53,
        "source": EVENT_SOURCE_F53,
        "subject": f"batch-job/{item['id']}",
        "time": now_iso,
        "datacontenttype": "application/json",
        "data": {
            "feature_id": FEATURE_ID,
            "action": action,
            "actor_id": actor_id,
            "tenant_id": item["tenant_id"],
            "job_id": item["id"],
            "provider": item["provider"],
            "urgency": item["urgency"],
            "sla_minutes": item["sla_minutes"],
            "sync_cost_usd": item["sync_cost_usd"],
            "effective_cost_usd": item["effective_cost_usd"],
            "savings_pct": item["savings_pct"],
            "auto_promoted_sync": item["auto_promoted_sync"],
            "status": item["status"],
            "version": item["version"],
            "payload_hash": item["payload_hash"],
            "audit_checksum": item["audit_checksum"],
        },
    }


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a SQLite row into a clean API-safe dictionary."""
    try:
        metadata = json.loads(str(row["payload_json"]))
    except Exception:
        metadata = {}
    return {
        "id": str(row["id"]),
        "feature_id": FEATURE_ID,
        "tenant_id": str(row["tenant_id"]),
        "idempotency_key": str(row["idempotency_key"]),
        "provider": str(row["provider"]),
        "urgency": str(row["urgency"]),
        "sla_minutes": int(row["sla_minutes"]),
        "sync_cost_usd": float(row["sync_cost_usd"]),
        "effective_cost_usd": float(row["effective_cost_usd"]),
        "savings_pct": float(row["savings_pct"]),
        "auto_promoted_sync": bool(row["auto_promoted_sync"]),
        "encrypted_payload_b64": str(row["encrypted_payload_b64"]),
        "status": str(row["status"]),
        "version": int(row["version"]),
        "payload_metadata": metadata,
        "payload_hash": str(row["payload_hash"]),
        "audit_checksum": str(row["audit_checksum"]),
        "degraded_fallback_used": bool(row["degraded_fallback_used"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
    }


class BatchAsyncQueueStore:
    """Thread-safe SQLite WAL repository for R38-F53 batch async jobs."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        signing_secret: Optional[str] = None,
    ) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._signing_secret = load_validated_signing_secret(signing_secret)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _build_metadata_json(
        self,
        *,
        decision: PricingDecision,
        payload_hash: str,
        actor_id: str,
        extra_metadata: Optional[Mapping[str, Any]] = None,
    ) -> str:
        """Build non-plaintext metadata stored in payload_json."""
        meta: dict[str, Any] = {
            "feature_id": FEATURE_ID,
            "provider": decision.provider,
            "urgency": decision.urgency,
            "sla_minutes": decision.sla_minutes,
            "sync_cost_usd": decision.sync_cost_usd,
            "effective_cost_usd": decision.effective_cost_usd,
            "savings_pct": decision.savings_pct,
            "auto_promoted_sync": decision.auto_promoted_sync,
            "encryption": "AES-256-GCM",
            "payload_sha256": payload_hash,
            "submitted_by": actor_id,
        }
        if extra_metadata:
            safe_extra = {
                str(k): v
                for k, v in extra_metadata.items()
                if str(k) not in {"payload", "secret", "api_key", "token"}
            }
            meta["tags"] = safe_extra
        return _canonical_json(meta)

    def enqueue(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        idempotency_key: str,
        provider: str,
        urgency: str = "normal",
        sla_minutes: int = 60,
        sync_cost_usd: float = 0.0,
        payload: Mapping[str, Any] | str | bytes,
        metadata: Optional[Mapping[str, Any]] = None,
        degraded_fallback_used: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Enqueue a batch job idempotently with AES-256-GCM encryption.

        Returns ``(record_dict, idempotent_replay)``.
        """
        norm_key = idempotency_key.strip()
        if not norm_key:
            raise BatchQueueError(
                400, "INVALID_IDEMPOTENCY_KEY", "idempotency_key is required."
            )

        decision = evaluate_batch_pricing(
            provider=provider,
            urgency=urgency,
            sla_minutes=sla_minutes,
            sync_cost_usd=sync_cost_usd,
        )
        encrypted_b64, payload_hash = encrypt_batch_payload(
            payload,
            tenant_id=tenant_id,
            signing_secret=self._signing_secret,
        )

        with self._lock:
            existing = self._conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, norm_key),
            ).fetchone()
            if existing is not None:
                return _row_to_dict(existing), True

            now = time.time()
            job_id = f"bjob_{uuid.uuid4().hex}"
            payload_json = self._build_metadata_json(
                decision=decision,
                payload_hash=payload_hash,
                actor_id=actor_id,
                extra_metadata=metadata,
            )
            degraded_int = 1 if degraded_fallback_used else 0
            promoted_int = 1 if decision.auto_promoted_sync else 0
            candidate: dict[str, Any] = {
                "id": job_id,
                "tenant_id": tenant_id,
                "idempotency_key": norm_key,
                "provider": decision.provider,
                "urgency": decision.urgency,
                "sla_minutes": decision.sla_minutes,
                "sync_cost_usd": decision.sync_cost_usd,
                "effective_cost_usd": decision.effective_cost_usd,
                "savings_pct": decision.savings_pct,
                "auto_promoted_sync": promoted_int,
                "encrypted_payload_b64": encrypted_b64,
                "status": decision.status,
                "version": 1,
                "payload_json": payload_json,
                "payload_hash": payload_hash,
                "degraded_fallback_used": degraded_int,
                "created_at": now,
                "updated_at": now,
            }
            candidate["audit_checksum"] = compute_audit_checksum(
                candidate, self._signing_secret
            )

            try:
                self._conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME} (
                        id, tenant_id, idempotency_key, provider, urgency,
                        sla_minutes, sync_cost_usd, effective_cost_usd,
                        savings_pct, auto_promoted_sync, encrypted_payload_b64,
                        status, version, payload_json, payload_hash,
                        audit_checksum, degraded_fallback_used,
                        created_at, updated_at
                    ) VALUES (
                        ?, ?, ?, ?, ?,
                        ?, ?, ?,
                        ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?,
                        ?, ?
                    )
                    """,
                    (
                        candidate["id"],
                        candidate["tenant_id"],
                        candidate["idempotency_key"],
                        candidate["provider"],
                        candidate["urgency"],
                        candidate["sla_minutes"],
                        candidate["sync_cost_usd"],
                        candidate["effective_cost_usd"],
                        candidate["savings_pct"],
                        candidate["auto_promoted_sync"],
                        candidate["encrypted_payload_b64"],
                        candidate["status"],
                        candidate["version"],
                        candidate["payload_json"],
                        candidate["payload_hash"],
                        candidate["audit_checksum"],
                        candidate["degraded_fallback_used"],
                        candidate["created_at"],
                        candidate["updated_at"],
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                row = self._conn.execute(
                    f"""
                    SELECT * FROM {TABLE_NAME}
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, norm_key),
                ).fetchone()
                if row is None:
                    raise
                return _row_to_dict(row), True

            row = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ?",
                (job_id,),
            ).fetchone()
            assert row is not None
            return _row_to_dict(row), False

    def list_jobs(
        self,
        *,
        tenant_id: str,
        status: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List batch jobs scoped strictly to the authenticated tenant."""
        capped_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if provider:
            clauses.append("provider = ?")
            params.append(provider.strip().lower())
        where_sql = " AND ".join(clauses)
        params.extend([capped_limit, safe_offset])
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE {where_sql}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                tuple(params),
            ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def get_job(self, *, tenant_id: str, item_id: str) -> dict[str, Any]:
        """Retrieve a single job, enforcing tenant ownership."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ?",
                (item_id,),
            ).fetchone()
        if row is None:
            raise BatchQueueError(404, "NOT_FOUND", f"Batch job '{item_id}' not found.")
        if str(row["tenant_id"]) != tenant_id:
            raise BatchQueueError(
                403, "FORBIDDEN_TENANT", "Cross-tenant access is forbidden."
            )
        return _row_to_dict(row)

    def decrypt_job_payload(
        self,
        *,
        tenant_id: str,
        item_id: str,
    ) -> bytes:
        """Decrypt the stored AES-256-GCM payload for a tenant-owned job."""
        record = self.get_job(tenant_id=tenant_id, item_id=item_id)
        return decrypt_batch_payload(
            record["encrypted_payload_b64"],
            tenant_id=tenant_id,
            signing_secret=self._signing_secret,
        )

    def update_job(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        item_id: str,
        urgency: Optional[str] = None,
        sla_minutes: Optional[int] = None,
        status: Optional[str] = None,
        payload: Optional[Mapping[str, Any] | str | bytes] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        expected_version: Optional[int] = None,
    ) -> dict[str, Any]:
        """Update job pricing/status/payload with optimistic concurrency."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                raise BatchQueueError(
                    404, "NOT_FOUND", f"Batch job '{item_id}' not found."
                )
            if str(row["tenant_id"]) != tenant_id:
                raise BatchQueueError(
                    403, "FORBIDDEN_TENANT", "Cross-tenant access is forbidden."
                )

            current_version = int(row["version"])
            if expected_version is not None and current_version != expected_version:
                raise BatchQueueError(
                    409,
                    "VERSION_CONFLICT",
                    f"Expected version {expected_version}, found {current_version}.",
                )

            new_urgency = urgency if urgency is not None else str(row["urgency"])
            new_sla = (
                sla_minutes if sla_minutes is not None else int(row["sla_minutes"])
            )
            decision = evaluate_batch_pricing(
                provider=str(row["provider"]),
                urgency=new_urgency,
                sla_minutes=new_sla,
                sync_cost_usd=float(row["sync_cost_usd"]),
            )

            if status is not None:
                norm_status = status.strip().lower()
                if norm_status not in _ALLOWED_STATUS:
                    allowed = ", ".join(sorted(_ALLOWED_STATUS))
                    raise BatchQueueError(
                        400,
                        "INVALID_STATUS",
                        f"status must be one of: {allowed}.",
                    )
                new_status = norm_status
            else:
                new_status = decision.status

            if payload is not None:
                encrypted_b64, payload_hash = encrypt_batch_payload(
                    payload,
                    tenant_id=tenant_id,
                    signing_secret=self._signing_secret,
                )
            else:
                encrypted_b64 = str(row["encrypted_payload_b64"])
                payload_hash = str(row["payload_hash"])

            new_version = current_version + 1
            now = time.time()
            payload_json = self._build_metadata_json(
                decision=decision,
                payload_hash=payload_hash,
                actor_id=actor_id,
                extra_metadata=metadata,
            )
            promoted_int = 1 if decision.auto_promoted_sync else 0
            updated_row: dict[str, Any] = {
                "id": item_id,
                "tenant_id": tenant_id,
                "idempotency_key": str(row["idempotency_key"]),
                "provider": decision.provider,
                "urgency": decision.urgency,
                "sla_minutes": decision.sla_minutes,
                "sync_cost_usd": decision.sync_cost_usd,
                "effective_cost_usd": decision.effective_cost_usd,
                "savings_pct": decision.savings_pct,
                "auto_promoted_sync": promoted_int,
                "encrypted_payload_b64": encrypted_b64,
                "status": new_status,
                "version": new_version,
                "payload_json": payload_json,
                "payload_hash": payload_hash,
                "degraded_fallback_used": int(row["degraded_fallback_used"]),
                "created_at": float(row["created_at"]),
                "updated_at": now,
            }
            updated_row["audit_checksum"] = compute_audit_checksum(
                updated_row, self._signing_secret
            )

            self._conn.execute(
                f"""
                UPDATE {TABLE_NAME}
                SET urgency = ?,
                    sla_minutes = ?,
                    effective_cost_usd = ?,
                    savings_pct = ?,
                    auto_promoted_sync = ?,
                    encrypted_payload_b64 = ?,
                    status = ?,
                    version = ?,
                    payload_json = ?,
                    payload_hash = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    updated_row["urgency"],
                    updated_row["sla_minutes"],
                    updated_row["effective_cost_usd"],
                    updated_row["savings_pct"],
                    updated_row["auto_promoted_sync"],
                    updated_row["encrypted_payload_b64"],
                    updated_row["status"],
                    updated_row["version"],
                    updated_row["payload_json"],
                    updated_row["payload_hash"],
                    updated_row["audit_checksum"],
                    updated_row["updated_at"],
                    item_id,
                    tenant_id,
                    current_version,
                ),
            )
            self._conn.commit()
            refreshed = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert refreshed is not None
            return _row_to_dict(refreshed)

    def delete_job(self, *, tenant_id: str, item_id: str) -> dict[str, Any]:
        """Delete a tenant-owned batch job and return the deleted snapshot."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                raise BatchQueueError(
                    404, "NOT_FOUND", f"Batch job '{item_id}' not found."
                )
            if str(row["tenant_id"]) != tenant_id:
                raise BatchQueueError(
                    403, "FORBIDDEN_TENANT", "Cross-tenant access is forbidden."
                )
            snapshot = _row_to_dict(row)
            self._conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
        return snapshot

    def verify_audit_checksum(self, record: Mapping[str, Any]) -> bool:
        """Verify HMAC-SHA256 audit checksum in constant time."""
        actual = record.get("audit_checksum")
        if not isinstance(actual, str) or not actual:
            return False
        expected = compute_audit_checksum(record, self._signing_secret)
        return hmac.compare_digest(expected, actual)


__all__ = [
    "BATCH_DISCOUNT_MULTIPLIER",
    "BATCH_ELIGIBLE_PROVIDERS",
    "BATCH_SAVINGS_PCT",
    "BatchAsyncQueueStore",
    "BatchQueueError",
    "EVENT_SOURCE_F53",
    "EVENT_TYPE_F53",
    "FEATURE_ID",
    "FEATURE_NAME",
    "MIN_BATCH_SLA_MINUTES",
    "PricingDecision",
    "TABLE_NAME",
    "build_cloud_event",
    "compute_audit_checksum",
    "decrypt_batch_payload",
    "derive_tenant_aes_key",
    "encrypt_batch_payload",
    "evaluate_batch_pricing",
]
