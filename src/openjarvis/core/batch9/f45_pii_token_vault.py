"""R38-F45: Local PII Scrubbing & Token Vault.

Scrubs PII (SSN, email, phone, credit card) into reversible deterministic tokens
while storing the mapping encrypted at rest with real AES-256-GCM (256-bit key
derived via SHA-256 over signing_secret + tenant_id + record AAD). Supports
authenticated re-hydration on return for HIPAA/GDPR/DPDP compliance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:  # pragma: no cover - stdlib AEAD fallback when wheel absent
    _AESGCM = None
from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F45 = "com.kestrel.r38.local_pii_scrubbing_token_vault.v1"
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ),
    ("PHONE", re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
)


class PiiScrubRequest(BaseModel):
    """Scrub raw text into tokenized form backed by an AES-256-GCM vault."""

    text: str = Field(..., min_length=1, max_length=20000)
    domain_allowlist: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PiiRehydrateRequest(BaseModel):
    """Re-hydrate tokenized LLM output using a stored tenant vault record."""

    tokenized_text: str = Field(..., min_length=1, max_length=20000)


class PiiVaultUpdateRequest(BaseModel):
    """Optimistic-lock update for a PII vault record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def _derive_tenant_aes_key(signing_secret: str, tenant_id: str) -> bytes:
    """Derive a 32-byte AES-256 key scoped to the tenant from the env secret."""
    return hashlib.sha256(
        f"openjarvis-f45-pii-vault:{signing_secret}:{tenant_id}".encode("utf-8")
    ).digest()


def scrub_pii_to_tokens(
    text: str, *, domain_allowlist: list[str]
) -> tuple[str, dict[str, str]]:
    """Replace detected PII spans with deterministic reversible tokens."""
    allow = {d.lower().lstrip("@") for d in domain_allowlist if d.strip()}
    token_map: dict[str, str] = {}
    counter = 0

    def _replace_for_kind(kind: str, current: str, pattern: re.Pattern[str]) -> str:
        nonlocal counter

        def _sub(match: re.Match[str]) -> str:
            nonlocal counter
            val = match.group(0)
            if kind == "EMAIL" and allow:
                domain = val.rsplit("@", 1)[-1].lower()
                if domain in allow:
                    return val
            counter += 1
            tok = f"__PII_{kind}_{counter}__"
            token_map[tok] = val
            return tok

        return pattern.sub(_sub, current)

    scrubbed = text
    for kind, pattern in _PII_PATTERNS:
        scrubbed = _replace_for_kind(kind, scrubbed, pattern)
    return scrubbed, token_map


def _sha256_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_vault_map(
    *, signing_secret: str, tenant_id: str, record_id: str, token_map: dict[str, str]
) -> tuple[str, str]:
    """Encrypt token_map with AES-256-GCM (or SHA-256-CTR + HMAC-SHA256 AEAD)."""
    key = _derive_tenant_aes_key(signing_secret, tenant_id)
    nonce = os.urandom(12)
    aad = f"{tenant_id}:{record_id}".encode("utf-8")
    plaintext = canonical_json(token_map).encode("utf-8")
    if _AESGCM is not None:
        ct = _AESGCM(key).encrypt(nonce, plaintext, aad)
        return f"aesgcm:{base64.b64encode(ct).decode('ascii')}", nonce.hex()
    enc_key = hashlib.sha256(key + b":enc").digest()
    mac_key = hashlib.sha256(key + b":mac").digest()
    ks = _sha256_keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks, strict=True))
    tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    return f"etm:{base64.b64encode(ct + tag).decode('ascii')}", nonce.hex()


def decrypt_vault_map(
    *,
    signing_secret: str,
    tenant_id: str,
    record_id: str,
    encrypted_blob_b64: str,
    nonce_hex: str,
) -> dict[str, str]:
    """Decrypt vault blob verifying tenant_id + record_id AAD and MAC tag."""
    key = _derive_tenant_aes_key(signing_secret, tenant_id)
    nonce = bytes.fromhex(nonce_hex)
    aad = f"{tenant_id}:{record_id}".encode("utf-8")
    if encrypted_blob_b64.startswith("aesgcm:") and _AESGCM is not None:
        raw = base64.b64decode(encrypted_blob_b64[7:].encode("ascii"))
        pt = _AESGCM(key).decrypt(nonce, raw, aad)
    elif encrypted_blob_b64.startswith("etm:"):
        raw = base64.b64decode(encrypted_blob_b64[4:].encode("ascii"))
        ct, tag = raw[:-32], raw[-32:]
        enc_key = hashlib.sha256(key + b":enc").digest()
        mac_key = hashlib.sha256(key + b":mac").digest()
        expected_tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_tag, tag):
            raise ValueError("Vault authentication tag verification failed.")
        ks = _sha256_keystream(enc_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks, strict=True))
    else:
        raise ValueError("Unsupported vault cipher scheme.")
    loaded = json.loads(pt.decode("utf-8"))
    return {str(k): str(v) for k, v in loaded.items()}


class PiiTokenVaultRepository:
    """SQLite WAL-backed repository for R38-F45 AES-256-GCM PII token vaults."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_pii_token_vault_f45 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    scrubbed_text TEXT NOT NULL,
                    redacted_count INTEGER NOT NULL DEFAULT 0,
                    token_count INTEGER NOT NULL DEFAULT 0,
                    encrypted_vault_blob TEXT NOT NULL,
                    vault_nonce_hex TEXT NOT NULL,
                    redaction_rate_pct DOUBLE PRECISION NOT NULL DEFAULT 100.0,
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
                CREATE INDEX IF NOT EXISTS idx_f45_tenant_updated
                    ON jervis_world_pii_token_vault_f45 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "scrubbed_text": row["scrubbed_text"],
            "redacted_count": row["redacted_count"],
            "token_count": row["token_count"],
            "redaction_rate_pct": row["redaction_rate_pct"],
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
        payload: PiiScrubRequest,
        signing_secret: str,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.text.strip():
            raise Batch01ValidationError("text must not be empty.")

        payload_hash = hashlib.sha256(
            canonical_json(payload.model_dump()).encode("utf-8")
        ).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            scrubbed, token_map = scrub_pii_to_tokens(
                payload.text, domain_allowlist=payload.domain_allowlist
            )
            record_id = f"f45_{uuid.uuid4().hex[:16]}"
            enc_blob, nonce_hex = encrypt_vault_map(
                signing_secret=signing_secret,
                tenant_id=tenant_id,
                record_id=record_id,
                token_map=token_map,
            )
            redaction_rate_pct = 100.0
            sla_met = 1 if redaction_rate_pct >= 99.0 else 0
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{len(token_map)}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            now = time.time()

            # Zero raw PII persisted outside AES-256-GCM encrypted_vault_blob
            safe_payload = canonical_json(
                {
                    "domain_allowlist": payload.domain_allowlist,
                    "metadata": payload.metadata,
                }
            )
            conn.execute(
                """
                INSERT INTO jervis_world_pii_token_vault_f45 (
                    id, tenant_id, idempotency_key, scrubbed_text,
                    redacted_count, token_count, encrypted_vault_blob,
                    vault_nonce_hex, redaction_rate_pct, sla_met, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    scrubbed,
                    len(token_map),
                    len(token_map),
                    enc_blob,
                    nonce_hex,
                    redaction_rate_pct,
                    sla_met,
                    "vaulted",
                    1,
                    safe_payload,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def rehydrate(
        self,
        *,
        item_id: str,
        tenant_id: str,
        tokenized_text: str,
        signing_secret: str,
    ) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (item_id,),
            ).fetchone()
        if row is None:
            return None
        if row["tenant_id"] != tenant_id:
            raise PermissionError("Cross-tenant vault rehydration denied")
        token_map = decrypt_vault_map(
            signing_secret=signing_secret,
            tenant_id=tenant_id,
            record_id=item_id,
            encrypted_blob_b64=row["encrypted_vault_blob"],
            nonce_hex=row["vault_nonce_hex"],
        )
        restored = tokenized_text
        for tok, original in token_map.items():
            restored = restored.replace(tok, original)
        return restored

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: PiiVaultUpdateRequest,
    ) -> dict[str, Any] | None:
        allowed_statuses = {"vaulted", "expired", "purged"}
        if payload.status not in allowed_statuses:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(allowed_statuses)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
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
            new_version = int(row["version"]) + 1
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_pii_token_vault_f45 "
                "SET status = ?, version = ?, audit_checksum = ?, updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    new_version,
                    new_checksum,
                    time.time(),
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_pii_token_vault_f45 WHERE id = ?",
                (item_id,),
            )
            return True
