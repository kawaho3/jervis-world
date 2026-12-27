"""R38-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode.

Stores client-encrypted AES-256-GCM ciphertext envelopes with zero-knowledge
guarantees (server never receives plaintext or raw key material), enforces
per-tenant nonce uniqueness, SHA-256 hash-chained tamper-evident audit ledger,
and Zanzibar-style ReBAC relation validation.
"""

from __future__ import annotations

import base64
import binascii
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

EVENT_TYPE_F18 = "com.kestrel.r38.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
ALLOWED_CIPHERS = {"AES-256-GCM", "XChaCha20-Poly1305"}
ALLOWED_REBAC_RELATIONS = {"owner", "editor", "viewer", "auditor"}


class E2EEVaultCreateRequest(BaseModel):
    """Create request storing a client-encrypted zero-knowledge envelope."""

    vault_id: str = Field(..., min_length=3, max_length=120)
    key_id: str = Field(..., min_length=3, max_length=120)
    cipher_algorithm: str = Field(default="AES-256-GCM")
    nonce_b64: str = Field(..., min_length=12, max_length=128)
    ciphertext_b64: str = Field(..., min_length=4, max_length=100_000)
    auth_tag_b64: str = Field(..., min_length=16, max_length=128)
    rebac_relation: str = Field(default="owner")
    metadata: dict[str, Any] = Field(default_factory=dict)


class E2EEVaultUpdateRequest(BaseModel):
    """Optimistic-lock update request for E2EE vault metadata/rotation."""

    expected_version: int = Field(..., ge=1)
    status: str | None = Field(default=None, min_length=2, max_length=32)
    rebac_relation: str | None = None
    metadata: dict[str, Any] | None = None


def _decode_b64_strict(value: str, field_name: str) -> bytes:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise Batch01ValidationError(
            f"{field_name} must be valid canonical Base64."
        ) from exc
    if not raw:
        raise Batch01ValidationError(f"{field_name} must decode to non-empty bytes.")
    return raw


def validate_zk_envelope(payload: E2EEVaultCreateRequest) -> str:
    """Validate zero-knowledge envelope geometry and return ciphertext SHA-256."""
    if payload.cipher_algorithm not in ALLOWED_CIPHERS:
        raise Batch01ValidationError(
            f"Unsupported cipher_algorithm '{payload.cipher_algorithm}'."
        )
    if payload.rebac_relation not in ALLOWED_REBAC_RELATIONS:
        raise Batch01ValidationError(
            f"Invalid rebac_relation '{payload.rebac_relation}'."
        )
    nonce = _decode_b64_strict(payload.nonce_b64, "nonce_b64")
    ciphertext = _decode_b64_strict(payload.ciphertext_b64, "ciphertext_b64")
    auth_tag = _decode_b64_strict(payload.auth_tag_b64, "auth_tag_b64")
    if payload.cipher_algorithm == "AES-256-GCM" and len(nonce) != 12:
        raise Batch01ValidationError("AES-256-GCM nonce_b64 must decode to 12 bytes.")
    if payload.cipher_algorithm == "XChaCha20-Poly1305" and len(nonce) != 24:
        raise Batch01ValidationError(
            "XChaCha20-Poly1305 nonce_b64 must decode to 24 bytes."
        )
    if len(auth_tag) < 16:
        raise Batch01ValidationError("auth_tag_b64 must decode to at least 16 bytes.")
    return hashlib.sha256(nonce + ciphertext + auth_tag).hexdigest()


class E2EEVaultRepository:
    """SQLite WAL-backed repository for R38-F18 zero-knowledge vault entries."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_security_audit_ledger_f18 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    vault_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    cipher_algorithm TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    auth_tag_b64 TEXT NOT NULL,
                    ciphertext_sha256 TEXT NOT NULL,
                    prev_ledger_hash TEXT NOT NULL,
                    ledger_hash TEXT NOT NULL,
                    rebac_relation TEXT NOT NULL,
                    status TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
                    created_at DOUBLE PRECISION NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL,
                    UNIQUE (tenant_id, idempotency_key),
                    UNIQUE (tenant_id, nonce_b64)
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f18_tenant_updated
                    ON jervis_world_security_audit_ledger_f18
                    (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "vault_id": row["vault_id"],
            "key_id": row["key_id"],
            "cipher_algorithm": row["cipher_algorithm"],
            "nonce_b64": row["nonce_b64"],
            "ciphertext_b64": row["ciphertext_b64"],
            "auth_tag_b64": row["auth_tag_b64"],
            "ciphertext_sha256": row["ciphertext_sha256"],
            "prev_ledger_hash": row["prev_ledger_hash"],
            "ledger_hash": row["ledger_hash"],
            "rebac_relation": row["rebac_relation"],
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
        payload: E2EEVaultCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")

        payload_dict = payload.model_dump()
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_security_audit_ledger_f18 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            ciphertext_sha256 = validate_zk_envelope(payload)
            nonce_dup = conn.execute(
                "SELECT id FROM jervis_world_security_audit_ledger_f18 "
                "WHERE tenant_id = ? AND nonce_b64 = ?",
                (tenant_id, payload.nonce_b64),
            ).fetchone()
            if nonce_dup is not None:
                raise Batch01ConflictError(
                    "Nonce reuse detected for this tenant; unique nonce required."
                )

            prev_row = conn.execute(
                "SELECT ledger_hash FROM jervis_world_security_audit_ledger_f18 "
                "WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_ledger_hash = prev_row["ledger_hash"] if prev_row else "0" * 64
            record_id = f"f18_{uuid.uuid4().hex[:16]}"
            ledger_hash = hashlib.sha256(
                f"{prev_ledger_hash}:{record_id}:{tenant_id}:{ciphertext_sha256}".encode(
                    "utf-8"
                )
            ).hexdigest()
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{payload_hash}:{ledger_hash}".encode("utf-8")
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            conn.execute(
                """
                INSERT INTO jervis_world_security_audit_ledger_f18 (
                    id, tenant_id, idempotency_key, vault_id, key_id,
                    cipher_algorithm, nonce_b64, ciphertext_b64, auth_tag_b64,
                    ciphertext_sha256, prev_ledger_hash, ledger_hash,
                    rebac_relation, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    payload.vault_id,
                    payload.key_id,
                    payload.cipher_algorithm,
                    payload.nonce_b64,
                    payload.ciphertext_b64,
                    payload.auth_tag_b64,
                    ciphertext_sha256,
                    prev_ledger_hash,
                    ledger_hash,
                    payload.rebac_relation,
                    "sealed",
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
                "SELECT * FROM jervis_world_security_audit_ledger_f18 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_security_audit_ledger_f18 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_security_audit_ledger_f18 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: E2EEVaultUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"sealed", "rotated", "revoked", "archived"}
        if payload.status is not None and payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        if (
            payload.rebac_relation is not None
            and payload.rebac_relation not in ALLOWED_REBAC_RELATIONS
        ):
            raise Batch01ValidationError(
                f"Invalid rebac_relation '{payload.rebac_relation}'."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_security_audit_ledger_f18 WHERE id = ?",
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
            new_status = payload.status or row["status"]
            new_rel = payload.rebac_relation or row["rebac_relation"]
            new_meta = (
                canonical_json(payload.metadata)
                if payload.metadata is not None
                else row["payload_json"]
            )
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{new_status}:{new_rel}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_security_audit_ledger_f18 "
                "SET status = ?, rebac_relation = ?, version = ?, payload_json = ?, "
                "audit_checksum = ?, updated_at = ? WHERE id = ? AND version = ?",
                (
                    new_status,
                    new_rel,
                    new_version,
                    new_meta,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_security_audit_ledger_f18 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_security_audit_ledger_f18 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_security_audit_ledger_f18 WHERE id = ?",
                (item_id,),
            )
            return True
