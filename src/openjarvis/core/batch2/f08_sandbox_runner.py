"""R38-F08: Policy-Governed Agent Sandbox Runner."""

from __future__ import annotations

import hmac
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    canonical_json,
)
from openjarvis.core.platform_auth import resolve_platform_db_path, sha256_hex

EVENT_TYPE_F08 = "com.kestrel.r38.policy_governed_agent_sandbox_runner.v1"
ENTITY_F08 = "jervis_world_core_f08_state_f08"

FORBIDDEN_CAPABILITIES: frozenset[str] = frozenset(
    {
        "host_network",
        "raw_socket",
        "privileged_mount",
        "ptrace",
    }
)

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F08} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    runtime TEXT NOT NULL,
    policy_profile TEXT NOT NULL,
    command_digest TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    policy_verdict TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f08_tenant_updated
    ON {ENTITY_F08} (tenant_id, updated_at);
"""


class PolicyViolationError(Exception):
    """Raised when a strict sandbox policy blocks forbidden capabilities."""

    def __init__(self, message: str, denied_capabilities: list[str]) -> None:
        super().__init__(message)
        self.denied_capabilities = denied_capabilities


class SandboxRunCreateRequest(BaseModel):
    """Create a policy-governed agent sandbox execution request."""

    model_config = ConfigDict(extra="forbid")

    runtime: Literal["wasm", "microvm", "container"] = "wasm"
    policy_profile: Literal["strict", "standard", "readonly"] = "strict"
    entrypoint: str = Field(min_length=1, max_length=512)
    requested_capabilities: list[str] = Field(default_factory=list)
    memory_mb: int = Field(default=256, ge=32, le=4096)
    timeout_ms: int = Field(default=5000, ge=100, le=60000)


class SandboxRunUpdateRequest(BaseModel):
    """Optimistic-lock status update for a sandbox run record."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["QUEUED", "COMPLETED", "TERMINATED", "DENIED"]


def normalize_capabilities(capabilities: list[str]) -> list[str]:
    """Normalize and deduplicate requested capabilities in sorted order."""
    return sorted({cap.strip().lower() for cap in capabilities if cap.strip()})


def evaluate_policy(
    *,
    policy_profile: Literal["strict", "standard", "readonly"],
    requested_capabilities: list[str],
) -> tuple[Literal["ALLOWED", "DENIED"], list[str]]:
    """Evaluate requested sandbox capabilities against the policy profile.

    Under ``strict`` and ``readonly`` profiles, forbidden capabilities
    (``host_network``, ``raw_socket``, ``privileged_mount``, ``ptrace``) are
    denied. Under ``strict``, ``PolicyViolationError`` is raised to block
    execution outright.
    """
    normalized = normalize_capabilities(requested_capabilities)
    denied = [cap for cap in normalized if cap in FORBIDDEN_CAPABILITIES]
    if denied and policy_profile == "strict":
        joined = ", ".join(denied)
        raise PolicyViolationError(
            f"Strict policy blocked forbidden capabilities: {joined}.",
            denied_capabilities=denied,
        )
    if denied and policy_profile == "readonly":
        return "DENIED", denied
    return "ALLOWED", []


def compute_command_digest(payload: SandboxRunCreateRequest) -> str:
    """Compute a deterministic SHA-256 digest of the sandbox command spec."""
    spec = {
        "runtime": payload.runtime,
        "policy_profile": payload.policy_profile,
        "entrypoint": payload.entrypoint,
        "requested_capabilities": normalize_capabilities(
            payload.requested_capabilities
        ),
        "memory_mb": payload.memory_mb,
        "timeout_ms": payload.timeout_ms,
    }
    return sha256_hex(canonical_json(spec))


class SandboxRunnerRepository:
    """Thread-safe SQLite WAL repository for R38-F08 sandbox runs."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path = resolve_platform_db_path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: SandboxRunCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")

        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F08} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            verdict, _denied = evaluate_policy(
                policy_profile=payload.policy_profile,
                requested_capabilities=payload.requested_capabilities,
            )
            command_digest = compute_command_digest(payload)
            if verdict == "DENIED":
                status = "DENIED"
                exit_code = 126
            else:
                status = "COMPLETED"
                exit_code = 0

            now = time.time()
            rec_id = f"f08_{uuid.uuid4().hex}"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload.runtime}:{payload.policy_profile}:"
                f"{command_digest}:{verdict}:{exit_code}:{status}:1"
            )
            self._conn.execute(
                f"""
                INSERT INTO {ENTITY_F08}
                    (id, tenant_id, idempotency_key, runtime, policy_profile,
                     command_digest, exit_code, policy_verdict, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.runtime,
                    payload.policy_profile,
                    command_digest,
                    exit_code,
                    verdict,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F08} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {ENTITY_F08} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {ENTITY_F08} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: SandboxRunUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT * FROM {ENTITY_F08} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                raise PermissionError("Cross-tenant update forbidden.")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{next_ver}"
            )
            self._conn.execute(
                f"""
                UPDATE {ENTITY_F08}
                SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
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
                f"SELECT * FROM {ENTITY_F08} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._lock:
            existing = self._conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F08} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(str(existing["tenant_id"]), tenant_id):
                return False
            self._conn.execute(
                f"DELETE FROM {ENTITY_F08} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            self._conn.commit()
            return True
