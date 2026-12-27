"""DB-backed platform authentication, tenant membership, and HMAC-SHA256 signing.

Zero spoofable identity/role headers: callers authenticate exclusively via
SHA-256 hashed API keys (``Authorization: Bearer <key>`` or ``X-API-Key``) or
DB-verified sessions (``X-Session-Token`` + ``X-Tenant-Id`` membership lookup).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence

from fastapi import Request
from fastapi.responses import JSONResponse

from openjarvis.core.platform_database import RepositoryDatabase, database_for

_ROLE_RANK: dict[str, int] = {
    "reader": 1,
    "operator": 2,
    "writer": 2,
    "admin": 3,
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS platform_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    roles_json TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at DOUBLE PRECISION,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_platform_api_keys_tenant
    ON platform_api_keys (tenant_id, revoked);

CREATE TABLE IF NOT EXISTS platform_sessions (
    session_id TEXT PRIMARY KEY,
    session_hash TEXT NOT NULL UNIQUE,
    actor_id TEXT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS platform_memberships (
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (tenant_id, actor_id)
);
"""


def sha256_hex(value: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_validated_signing_secret(
    explicit_secret: Optional[str] = None,
    *,
    env_var: str = "OPENJARVIS_SIGNING_SECRET",
) -> str:
    """Load and validate an HMAC-SHA256 signing secret (minimum 32 chars)."""
    secret = explicit_secret if explicit_secret is not None else os.environ.get(env_var)
    if not secret or len(secret.strip()) < 32:
        raise ValueError(
            f"Signing secret missing or shorter than 32 characters ({env_var})."
        )
    return secret.strip()


def sign_hmac_sha256(message: str, secret: str) -> str:
    """Compute HMAC-SHA256 hex signature."""
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_hmac_sha256(message: str, signature: str, secret: str) -> bool:
    """Constant-time verification of an HMAC-SHA256 hex signature."""
    expected = sign_hmac_sha256(message, secret)
    return signature.isascii() and hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class AuthPrincipal:
    """Server-verified authenticated principal resolved from SQLite/DB."""

    tenant_id: str
    actor_id: str
    roles: tuple[str, ...]
    auth_method: str
    credential_id: str

    def has_role(self, required_role: str) -> bool:
        req = _ROLE_RANK.get(required_role.lower(), 99)
        best = max((_ROLE_RANK.get(r.lower(), 0) for r in self.roles), default=0)
        return best >= req


class PlatformAuthError(Exception):
    """Fail-closed authentication or authorization exception."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_response(self) -> JSONResponse:
        return JSONResponse(
            status_code=self.status_code,
            content={"detail": {"code": self.code, "message": self.message}},
            headers={"Cache-Control": "no-store"},
        )


def resolve_platform_db_path(explicit: Path | str | None = None) -> Path:
    """Resolve the persistent SQLite DB path for platform auth & Batch state."""
    if explicit is not None:
        return Path(explicit)
    env_path = os.environ.get("OPENJARVIS_PLATFORM_DB")
    if env_path:
        return Path(env_path)
    return Path.home() / ".openjarvis" / "jervis_world_platform.sqlite3"


class SQLiteAuthRepository:
    """Platform credentials in the shared database (legacy name for callers)."""

    def __init__(self, db_path: RepositoryDatabase | Path | str | None = None) -> None:
        self.database = database_for(db_path)
        self._owned = self.database is not db_path
        try:
            with self.database.transaction("platform:schema") as conn:
                conn.executescript(_SCHEMA_SQL)
        except BaseException:
            self.close()
            raise

    @property
    def db_path(self) -> Path | None:
        return self.database.path

    def close(self) -> None:
        if self._owned:
            self.database.close()

    @staticmethod
    def _validate(tenant_id: str, actor_id: str, roles: Sequence[str]) -> None:
        if not tenant_id.strip() or not actor_id.strip():
            raise ValueError("Tenant and actor required")
        if not roles or any(role not in _ROLE_RANK for role in roles):
            raise ValueError("Unknown or missing role")

    def create_api_key(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        roles: Sequence[str] = ("writer",),
        expires_in_seconds: Optional[float] = None,
    ) -> str:
        """Mint a new API key, persist only its SHA-256 digest, and return raw key."""
        if expires_in_seconds is not None and not math.isfinite(expires_in_seconds):
            raise ValueError("Invalid expiry")
        raw_key = f"jw_{secrets.token_urlsafe(32)}"
        key_hash = sha256_hex(raw_key)
        key_id = f"key_{uuid.uuid4().hex}"
        now = time.time()
        expires_at = (
            now + float(expires_in_seconds) if expires_in_seconds is not None else None
        )
        self._validate(tenant_id, actor_id, roles)
        roles_json = json.dumps(list(roles))
        with self.database.transaction(f"credentials:{tenant_id}") as conn:
            conn.execute(
                """
                INSERT INTO platform_api_keys
                    (id, tenant_id, actor_id, key_hash, roles_json,
                     revoked, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    key_id,
                    tenant_id,
                    actor_id,
                    key_hash,
                    roles_json,
                    expires_at,
                    now,
                ),
            )
        return raw_key

    def revoke_api_key(self, raw_key: str) -> None:
        """Revoke an API key by its SHA-256 hash."""
        key_hash = sha256_hex(raw_key)
        with self.database.transaction(key_hash) as conn:
            conn.execute(
                "UPDATE platform_api_keys SET revoked = 1 WHERE key_hash = ?",
                (key_hash,),
            )

    def lookup_api_key(self, raw_key: str) -> Optional[AuthPrincipal]:
        """Resolve an active, non-expired API key from storage."""
        key_hash = sha256_hex(raw_key)
        with self.database.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM platform_api_keys WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
        if row is None or int(row["revoked"]) != 0:
            return None
        expires_at = row["expires_at"]
        if expires_at is not None and float(expires_at) <= time.time():
            return None
        if not hmac.compare_digest(str(row["key_hash"]), key_hash):
            return None
        roles = tuple(json.loads(str(row["roles_json"])))
        return AuthPrincipal(
            tenant_id=str(row["tenant_id"]),
            actor_id=str(row["actor_id"]),
            roles=roles,
            auth_method="api_key",
            credential_id=str(row["id"]),
        )

    def create_session_and_membership(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        roles: Sequence[str] = ("writer",),
        ttl_seconds: float = 3600.0,
    ) -> str:
        """Create a DB-backed session token and tenant membership record."""
        if not math.isfinite(ttl_seconds):
            raise ValueError("Invalid session lifetime")
        raw_token = f"jws_{secrets.token_urlsafe(32)}"
        session_hash = sha256_hex(raw_token)
        session_id = f"sess_{uuid.uuid4().hex}"
        now = time.time()
        expires_at = now + float(ttl_seconds)
        self._validate(tenant_id, actor_id, roles)
        roles_json = json.dumps(list(roles))
        with self.database.transaction(f"credentials:{tenant_id}") as conn:
            conn.execute(
                """
                INSERT INTO platform_sessions
                    (session_id, session_hash, actor_id,
                     expires_at, revoked, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (session_id, session_hash, actor_id, expires_at, now),
            )
            conn.execute(
                """
                INSERT INTO platform_memberships
                    (tenant_id, actor_id, roles_json, active, created_at)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(tenant_id, actor_id)
                DO UPDATE SET roles_json = excluded.roles_json, active = 1
                """,
                (tenant_id, actor_id, roles_json, now),
            )
        return raw_token

    def revoke_session(self, raw_token: str) -> None:
        """Invalidate a session in every tenant without persisting plaintext."""
        with self.database.transaction(sha256_hex(raw_token)) as conn:
            conn.execute(
                "UPDATE platform_sessions SET revoked=1 WHERE session_hash=?",
                (sha256_hex(raw_token),),
            )

    def lookup_session(
        self,
        raw_token: str,
        tenant_id: str,
    ) -> Optional[AuthPrincipal]:
        """Verify session token AND active membership in requested tenant."""
        session_hash = sha256_hex(raw_token)
        with self.database.transaction() as conn:
            sess = conn.execute(
                "SELECT * FROM platform_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
            if sess is None or int(sess["revoked"]) != 0:
                return None
            if float(sess["expires_at"]) <= time.time():
                return None
            if not hmac.compare_digest(str(sess["session_hash"]), session_hash):
                return None
            membership = conn.execute(
                """
                SELECT * FROM platform_memberships
                WHERE tenant_id = ? AND actor_id = ? AND active = 1
                """,
                (tenant_id, str(sess["actor_id"])),
            ).fetchone()
        if membership is None:
            return None
        roles = tuple(json.loads(str(membership["roles_json"])))
        return AuthPrincipal(
            tenant_id=tenant_id,
            actor_id=str(sess["actor_id"]),
            roles=roles,
            auth_method="session",
            credential_id=str(sess["session_id"]),
        )


class PlatformAuthGuard:
    """Fail-closed authentication & RBAC guard for Jervis-World routes."""

    def __init__(
        self,
        repo: SQLiteAuthRepository,
        *,
        signing_secret: Optional[str] = None,
    ) -> None:
        self._repo = repo
        self._signing_secret = load_validated_signing_secret(signing_secret)

    @property
    def signing_secret(self) -> str:
        return self._signing_secret

    @property
    def repo(self) -> SQLiteAuthRepository:
        return self._repo

    def authenticate_headers(
        self,
        headers: Mapping[str, str],
        *,
        required_role: str = "reader",
    ) -> AuthPrincipal:
        """Authenticate strictly from DB-backed API key or session token."""
        lower = {k.lower(): v.strip() for k, v in headers.items()}

        if (
            sum(
                bool(lower.get(name))
                for name in ("authorization", "x-api-key", "x-session-token")
            )
            > 1
        ):
            raise PlatformAuthError(401, "AMBIGUOUS_CREDENTIALS", "Use one credential.")
        raw_key: Optional[str] = None
        auth_header = lower.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            raw_key = auth_header[7:].strip()
        elif "x-api-key" in lower and lower["x-api-key"]:
            raw_key = lower["x-api-key"]

        principal: Optional[AuthPrincipal] = None
        if raw_key:
            principal = self._repo.lookup_api_key(raw_key)
            if principal is None:
                raise PlatformAuthError(
                    401,
                    "INVALID_API_KEY",
                    "API key is invalid, revoked, or expired.",
                )
        elif "x-session-token" in lower and lower["x-session-token"]:
            tenant_id = lower.get("x-tenant-id", "")
            if not tenant_id:
                raise PlatformAuthError(
                    401,
                    "MISSING_TENANT_SCOPE",
                    "Session authentication requires X-Tenant-Id membership scope.",
                )
            principal = self._repo.lookup_session(lower["x-session-token"], tenant_id)
            if principal is None:
                raise PlatformAuthError(
                    401,
                    "INVALID_SESSION",
                    "Session token is invalid, expired, or lacks tenant membership.",
                )
        else:
            raise PlatformAuthError(
                401,
                "AUTHENTICATION_REQUIRED",
                "Valid Bearer API key or session token is required.",
            )

        # API keys are already scoped in storage. X-Tenant-Id only selects
        # a verified membership for a session, never a different API key tenant.
        if not principal.has_role(required_role):
            raise PlatformAuthError(
                403,
                "INSUFFICIENT_ROLE",
                f"Role '{required_role}' is required for this operation.",
            )
        return principal

    def authenticate_request(
        self,
        request: Request,
        *,
        required_role: str = "reader",
    ) -> AuthPrincipal:
        """Authenticate an incoming FastAPI Request."""
        for name in ("authorization", "x-api-key", "x-session-token", "x-tenant-id"):
            if len(request.headers.getlist(name)) > 1:
                raise PlatformAuthError(
                    401, "AMBIGUOUS_CREDENTIALS", "Duplicate header."
                )
        headers = dict(request.headers)
        if getattr(request.state, "server_key_verified", False):
            # The outer middleware consumed this independent server credential.
            headers.pop("authorization", None)
        return self.authenticate_headers(headers, required_role=required_role)

    @staticmethod
    def assert_tenant_ownership(
        principal: AuthPrincipal,
        record_tenant_id: str,
    ) -> None:
        """Prevent cross-tenant IDOR by asserting exact tenant match."""
        if principal.tenant_id != record_tenant_id:
            raise PlatformAuthError(
                403,
                "FORBIDDEN_TENANT",
                "Cross-tenant access is forbidden.",
            )
