"""R38-F62: Cryptographic Signed Audit Ledger."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F62 = "com.kestrel.r38.cryptographic_signed_audit_ledger.v1"
_ALLOWED_FRAMEWORKS = frozenset({"SOC2", "EU_AI_ACT", "HIPAA", "ISO27001"})
_ALLOWED_STATUSES = frozenset({"verified", "worm_archived"})
_GENESIS_ROOT = "0" * 64
_WORM_PAYLOAD_THRESHOLD_BYTES = 65536


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class AuditLedgerEntryRequest(BaseModel):
    trace_id: str = Field(..., min_length=1, max_length=256)
    compliance_framework: str = Field(default="EU_AI_ACT", min_length=2, max_length=32)
    prompt_text: str = Field(..., max_length=524288)
    response_text: str = Field(..., max_length=524288)
    archive_to_worm: bool = False


class AuditLedgerUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


class SignedAuditLedgerRepository:
    def __init__(
        self,
        db_path: str,
        signing_secret: str | None = None,
    ) -> None:
        self._db_path = db_path
        self._signing_secret = (
            signing_secret or os.environ.get("OPENJARVIS_SIGNING_SECRET") or ""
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
                CREATE TABLE IF NOT EXISTS jervis_world_audit_ledger_f62 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    compliance_framework TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    response_sha256 TEXT NOT NULL,
                    merkle_leaf_hash TEXT NOT NULL,
                    prev_merkle_root TEXT NOT NULL,
                    merkle_root_hash TEXT NOT NULL,
                    encrypted_envelope_b64 TEXT NOT NULL,
                    storage_tier TEXT NOT NULL,
                    worm_locked INTEGER NOT NULL DEFAULT 0,
                    payload_bytes INTEGER NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f62_tenant_trace
                    ON jervis_world_audit_ledger_f62
                    (tenant_id, trace_id, updated_at)
                """
            )

    def _derive_aes_key(self) -> bytes:
        if not self._signing_secret:
            raise Batch01ValidationError("Signing secret is not configured.")
        return hashlib.sha256(self._signing_secret.encode("utf-8")).digest()

    def _encrypt_envelope(
        self, prompt_text: str, response_text: str
    ) -> tuple[str, int]:
        plaintext = json.dumps(
            {"prompt": prompt_text, "response": response_text},
            separators=(",", ":"),
        ).encode("utf-8")
        key = self._derive_aes_key()
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
        envelope_b64 = base64.b64encode(nonce + ciphertext).decode("ascii")
        return envelope_b64, len(plaintext)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "trace_id": row["trace_id"],
            "compliance_framework": row["compliance_framework"],
            "prompt_sha256": row["prompt_sha256"],
            "response_sha256": row["response_sha256"],
            "merkle_leaf_hash": row["merkle_leaf_hash"],
            "prev_merkle_root": row["prev_merkle_root"],
            "merkle_root_hash": row["merkle_root_hash"],
            "encrypted_envelope_b64": row["encrypted_envelope_b64"],
            "storage_tier": row["storage_tier"],
            "worm_locked": bool(row["worm_locked"]),
            "payload_bytes": row["payload_bytes"],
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
        payload: AuditLedgerEntryRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if payload.compliance_framework not in _ALLOWED_FRAMEWORKS:
            raise Batch01ValidationError(
                f"Invalid compliance_framework '{payload.compliance_framework}'. "
                f"Allowed: {sorted(_ALLOWED_FRAMEWORKS)}."
            )

        prompt_sha256 = _sha256_hex(payload.prompt_text)
        response_sha256 = _sha256_hex(payload.response_text)
        merkle_leaf_hash = _sha256_hex(
            f"{payload.trace_id}:{prompt_sha256}:{response_sha256}"
        )
        encrypted_envelope_b64, payload_bytes = self._encrypt_envelope(
            payload.prompt_text, payload.response_text
        )

        safe_payload = {
            "trace_id": payload.trace_id,
            "compliance_framework": payload.compliance_framework,
            "prompt_sha256": prompt_sha256,
            "response_sha256": response_sha256,
            "archive_to_worm": payload.archive_to_worm,
            "payload_bytes": payload_bytes,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = _sha256_hex(payload_json)

        if payload.archive_to_worm or payload_bytes > _WORM_PAYLOAD_THRESHOLD_BYTES:
            storage_tier = "worm_s3"
            worm_locked = 1
            status = "worm_archived"
        else:
            storage_tier = "hot_wal"
            worm_locked = 0
            status = "verified"

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            prev_row = conn.execute(
                "SELECT merkle_root_hash FROM jervis_world_audit_ledger_f62 "
                "WHERE tenant_id = ? ORDER BY rowid DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_merkle_root = (
                str(prev_row["merkle_root_hash"])
                if prev_row is not None
                else _GENESIS_ROOT
            )
            merkle_root_hash = _sha256_hex(f"{prev_merkle_root}:{merkle_leaf_hash}")

            record_id = f"f62_{uuid.uuid4().hex[:16]}"
            now = time.time()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            audit_checksum = _sha256_hex(f"{record_id}:{tenant_id}:{merkle_root_hash}")

            conn.execute(
                """
                INSERT INTO jervis_world_audit_ledger_f62 (
                    id, tenant_id, idempotency_key, trace_id,
                    compliance_framework, prompt_sha256, response_sha256,
                    merkle_leaf_hash, prev_merkle_root, merkle_root_hash,
                    encrypted_envelope_b64, storage_tier, worm_locked,
                    payload_bytes, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.trace_id,
                    payload.compliance_framework,
                    prompt_sha256,
                    response_sha256,
                    merkle_leaf_hash,
                    prev_merkle_root,
                    merkle_root_hash,
                    encrypted_envelope_b64,
                    storage_tier,
                    worm_locked,
                    payload_bytes,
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
                "SELECT * FROM jervis_world_audit_ledger_f62 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def verify_chain(self, tenant_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, trace_id, prompt_sha256, response_sha256, "
                "merkle_leaf_hash, prev_merkle_root, merkle_root_hash "
                "FROM jervis_world_audit_ledger_f62 "
                "WHERE tenant_id = ? ORDER BY rowid ASC",
                (tenant_id,),
            ).fetchall()

        expected_prev = _GENESIS_ROOT
        for row in rows:
            expected_leaf = _sha256_hex(
                f"{row['trace_id']}:{row['prompt_sha256']}:{row['response_sha256']}"
            )
            expected_root = _sha256_hex(f"{expected_prev}:{expected_leaf}")
            if (
                row["prev_merkle_root"] != expected_prev
                or row["merkle_leaf_hash"] != expected_leaf
                or row["merkle_root_hash"] != expected_root
            ):
                return {
                    "tenant_id": tenant_id,
                    "verified": False,
                    "entries_checked": len(rows),
                    "latest_merkle_root": expected_prev,
                    "broken_at_id": row["id"],
                }
            expected_prev = str(row["merkle_root_hash"])

        return {
            "tenant_id": tenant_id,
            "verified": True,
            "entries_checked": len(rows),
            "latest_merkle_root": expected_prev,
            "broken_at_id": None,
        }

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get(self, item_id: str, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 WHERE id = ?",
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
        payload: AuditLedgerUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 WHERE id = ?",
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
            new_storage_tier = (
                "worm_s3" if payload.status == "worm_archived" else row["storage_tier"]
            )
            new_worm_locked = (
                1 if payload.status == "worm_archived" else row["worm_locked"]
            )
            new_checksum = _sha256_hex(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}"
            )
            conn.execute(
                "UPDATE jervis_world_audit_ledger_f62 "
                "SET status = ?, storage_tier = ?, worm_locked = ?, version = ?, "
                "audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND tenant_id = ? AND version = ?",
                (
                    payload.status,
                    new_storage_tier,
                    new_worm_locked,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    tenant_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_audit_ledger_f62 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, worm_locked FROM jervis_world_audit_ledger_f62 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None or row["tenant_id"] != tenant_id:
                return None
            if bool(row["worm_locked"]):
                raise Batch01ConflictError(
                    "Cannot delete WORM-locked audit ledger entry."
                )
            conn.execute(
                "DELETE FROM jervis_world_audit_ledger_f62 "
                "WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return True
