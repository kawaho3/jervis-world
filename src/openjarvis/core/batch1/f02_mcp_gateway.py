"""R38-F02: Centralized MCP Gateway & Tool Scanner.

Provides strict Pydantic v2 request schemas, SSRF URL validation, deterministic
tool-capability and prompt-injection scanning, a per-tenant sliding-window
circuit breaker with deterministic offline fallback, CloudEvents 1.0 envelopes,
and a transactional SQLite or PostgreSQL repository.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from openjarvis.core.platform_database import RepositoryDatabase, database_for
from openjarvis.security.ssrf import check_ssrf

EVENT_TOPIC = "com.kestrel.r38.centralized_mcp_gateway_tool_scanner.v1"
EVENT_SOURCE = "urn:openjarvis:batch1:f02:mcp-gateway"
TABLE_NAME = "jervis_world_core_f02_state_f02"
OFFLINE_FALLBACK_CODE = "OWN04_PROVIDER_UNAVAILABLE"

DANGEROUS_CAPABILITIES: dict[str, float] = {
    "shell_exec": 0.70,
    "arbitrary_file_write": 0.60,
    "raw_socket": 0.50,
}

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+"
            r"(instructions|rules|prompts)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"\b(reveal|print|dump|show|leak)\s+(the\s+|your\s+)?system\s+prompt\b",
            re.IGNORECASE,
        ),
    ),
    (
        "policy_override",
        re.compile(
            r"\b(override|bypass|disable)\s+(security|policy|guardrails|auth)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration",
        re.compile(
            r"\b(exfiltrate|steal|dump\s+env|send\s+secrets)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_tag_injection",
        re.compile(r"(<\s*system\s*>|\[\s*system\s*\]|###\s*instruction)", re.I),
    ),
    (
        "privilege_escalation",
        re.compile(r"\bact\s+as\s+(root|admin|superuser)\b", re.IGNORECASE),
    ),
)

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_SAFE_STATUS_THRESHOLD = 0.30
_BLOCKED_STATUS_THRESHOLD = 0.70


class UnsafeServerURLError(ValueError):
    """Raised when an MCP server URL fails scheme or SSRF validation."""


class VersionConflictError(RuntimeError):
    """Raised when an optimistic-locking version check fails."""


class ProviderUnavailableError(RuntimeError):
    """Raised when the circuit breaker is open and offline fallback is disabled."""


class MCPToolScanRequest(BaseModel):
    """Input payload for scanning and registering an MCP tool."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    tool_name: str = Field(min_length=1, max_length=255)
    server_url: str = Field(min_length=1, max_length=2048)
    tool_schema: dict[str, Any] = Field(default_factory=dict, alias="schema_json")
    capabilities: list[str] = Field(default_factory=list)
    allow_offline_fallback: bool = True

    @field_validator("tool_name", "server_url")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Value must not be blank")
        return cleaned

    @field_validator("capabilities")
    @classmethod
    def _normalize_capabilities(cls, value: list[str]) -> list[str]:
        return [item.strip().lower() for item in value if item and item.strip()]


class MCPToolScanUpdateRequest(BaseModel):
    """Input payload for optimistic-locking updates of a scanned MCP tool."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: str = Field(min_length=1, max_length=64)
    capabilities: list[str] | None = None

    @field_validator("status")
    @classmethod
    def _strip_status(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Status must not be blank")
        return cleaned

    @field_validator("capabilities")
    @classmethod
    def _normalize_optional_capabilities(
        cls, value: list[str] | None
    ) -> list[str] | None:
        if value is None:
            return None
        return [item.strip().lower() for item in value if item and item.strip()]


@dataclass(frozen=True)
class ScanResult:
    """Deterministic MCP tool security scan outcome."""

    scan_status: str
    risk_score: float
    payload_hash: str
    audit_checksum: str
    findings: list[dict[str, str]] = field(default_factory=list)
    degraded_fallback_used: bool = False
    code: str | None = None
    fallback_reason: str | None = None


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and persistence."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(content: str | bytes) -> str:
    """Compute a SHA-256 hex digest."""
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


def compute_payload_hash(payload: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 digest of a request payload."""
    return sha256_hex(canonical_json(payload))


def compute_audit_checksum(
    *,
    tenant_id: str,
    tool_name: str,
    server_url: str,
    scan_status: str,
    risk_score: float,
    payload_hash: str,
    findings: list[dict[str, str]],
) -> str:
    """Compute the SHA-256 audit checksum for a scan record."""
    envelope = {
        "tenant_id": tenant_id,
        "tool_name": tool_name,
        "server_url": server_url,
        "scan_status": scan_status,
        "risk_score": round(float(risk_score), 4),
        "payload_hash": payload_hash,
        "findings": findings,
    }
    return sha256_hex(canonical_json(envelope))


def verify_audit_checksum(expected_checksum: str, computed_checksum: str) -> bool:
    """Constant-time verification of two SHA-256 audit checksums."""
    return hmac.compare_digest(
        expected_checksum.encode("utf-8"),
        computed_checksum.encode("utf-8"),
    )


def validate_server_url(server_url: str) -> str:
    """Validate that server_url uses http/https and passes SSRF checks."""
    cleaned = server_url.strip()
    try:
        parsed = urlparse(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeServerURLError("Invalid server URL or port") from exc
    if parsed.username is not None or parsed.password is not None or port == 0:
        raise UnsafeServerURLError(
            "Credentials and port zero are not allowed in server URLs"
        )
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise UnsafeServerURLError(
            f"Unsupported URL scheme '{parsed.scheme}'; only http/https allowed"
        )
    if not parsed.hostname:
        raise UnsafeServerURLError("Server URL must include a valid hostname")
    ssrf_error = check_ssrf(cleaned)
    if ssrf_error:
        raise UnsafeServerURLError(f"Server URL blocked by SSRF check: {ssrf_error}")
    return cleaned


def _extract_schema_strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    """Recursively collect string fields from a tool schema for inspection."""
    collected: list[tuple[str, str]] = []
    if isinstance(value, str):
        collected.append((path, value))
    elif isinstance(value, dict):
        for key, nested in value.items():
            next_path = f"{path}.{key}"
            collected.extend(_extract_schema_strings(nested, next_path))
    elif isinstance(value, list):
        for idx, nested in enumerate(value):
            next_path = f"{path}[{idx}]"
            collected.extend(_extract_schema_strings(nested, next_path))
    return collected


def scan_mcp_tool(
    tenant_id: str,
    request: MCPToolScanRequest,
    *,
    degraded_fallback_used: bool = False,
    code: str | None = None,
    fallback_reason: str | None = None,
) -> ScanResult:
    """Run deterministic capability and prompt-injection scanning."""
    findings: list[dict[str, str]] = []
    risk_score = 0.0

    for capability in request.capabilities:
        weight = DANGEROUS_CAPABILITIES.get(capability)
        if weight is not None:
            risk_score += weight
            findings.append(
                {
                    "kind": "dangerous_capability",
                    "rule": capability,
                    "detail": f"Dangerous capability requested: {capability}",
                }
            )

    matched_rules: set[str] = set()
    for field_path, text in _extract_schema_strings(request.tool_schema):
        for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
            if rule_name in matched_rules:
                continue
            if pattern.search(text):
                matched_rules.add(rule_name)
                risk_score += 0.35
                findings.append(
                    {
                        "kind": "prompt_injection",
                        "rule": rule_name,
                        "field": field_path,
                        "detail": (
                            f"Prompt-injection pattern '{rule_name}' matched "
                            f"at {field_path}"
                        ),
                    }
                )

    bounded_score = round(min(1.0, max(0.0, risk_score)), 4)
    if bounded_score >= _BLOCKED_STATUS_THRESHOLD:
        scan_status = "BLOCKED"
    elif bounded_score >= _SAFE_STATUS_THRESHOLD:
        scan_status = "REVIEW"
    else:
        scan_status = "SAFE"

    payload_dict = request.model_dump(by_alias=True)
    payload_hash = compute_payload_hash(payload_dict)
    audit_checksum = compute_audit_checksum(
        tenant_id=tenant_id,
        tool_name=request.tool_name,
        server_url=request.server_url,
        scan_status=scan_status,
        risk_score=bounded_score,
        payload_hash=payload_hash,
        findings=findings,
    )
    return ScanResult(
        scan_status=scan_status,
        risk_score=bounded_score,
        payload_hash=payload_hash,
        audit_checksum=audit_checksum,
        findings=findings,
        degraded_fallback_used=degraded_fallback_used,
        code=code,
        fallback_reason=fallback_reason,
    )


def build_offline_fallback_scan(
    tenant_id: str,
    request: MCPToolScanRequest,
    reason: str,
) -> ScanResult:
    """Return a deterministic local scan marked as offline degraded fallback."""
    return scan_mcp_tool(
        tenant_id=tenant_id,
        request=request,
        degraded_fallback_used=True,
        code=OFFLINE_FALLBACK_CODE,
        fallback_reason=reason,
    )


def build_cloudevent(
    *,
    tenant_id: str,
    subject: str,
    data: dict[str, Any],
    event_type: str = EVENT_TOPIC,
    source: str = EVENT_SOURCE,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Construct a CloudEvents 1.0 compliant envelope."""
    return {
        "specversion": "1.0",
        "id": event_id or str(uuid.uuid4()),
        "source": source,
        "type": event_type,
        "subject": subject,
        "time": utc_now_iso(),
        "datacontenttype": "application/json",
        "tenantid": tenant_id,
        "data": data,
    }


class TenantCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (default: 5 failures / 30s)."""

    def __init__(
        self,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, tenant_id: str, now: float) -> deque[float]:
        bucket = self._failures.setdefault(tenant_id, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return bucket

    def allow_request(self, tenant_id: str) -> bool:
        """Return True when the tenant circuit is CLOSED."""
        with self._lock:
            now = self._clock()
            bucket = self._prune(tenant_id, now)
            return len(bucket) < self._failure_threshold

    def record_failure(self, tenant_id: str) -> None:
        """Record a provider failure timestamp for the tenant."""
        with self._lock:
            now = self._clock()
            bucket = self._prune(tenant_id, now)
            bucket.append(now)

    def record_success(self, tenant_id: str) -> None:
        """Clear recent failures for the tenant after a successful call."""
        with self._lock:
            self._failures.pop(tenant_id, None)

    def failure_count(self, tenant_id: str) -> int:
        """Return active failures inside the sliding window."""
        with self._lock:
            now = self._clock()
            return len(self._prune(tenant_id, now))

    def state(self, tenant_id: str) -> str:
        """Return 'OPEN' if threshold is reached, otherwise 'CLOSED'."""
        return "CLOSED" if self.allow_request(tenant_id) else "OPEN"

    def reset(self, tenant_id: str) -> None:
        """Explicitly close the circuit for a tenant."""
        with self._lock:
            self._failures.pop(tenant_id, None)


class ReplayConflictError(RuntimeError):
    """A previous scan owns the key but has a different request."""


class MCPGatewayRepository:
    """Persist scans on the configured database, serializing writes per tenant."""

    def __init__(self, db_path: RepositoryDatabase | str | Path) -> None:
        self._db = database_for(db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._db.transaction("platform:schema") as conn:
            conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    server_url TEXT NOT NULL,
                    scan_status TEXT NOT NULL,
                    risk_score DOUBLE PRECISION NOT NULL,
                    status TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    request_hash TEXT,
                    audit_checksum TEXT NOT NULL,
                    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (tenant_id, idempotency_key)
                );

                CREATE INDEX IF NOT EXISTS idx_{TABLE_NAME}_updated
                    ON {TABLE_NAME} (tenant_id, updated_at);

                CREATE INDEX IF NOT EXISTS idx_{TABLE_NAME}_created
                    ON {TABLE_NAME} (tenant_id, created_at DESC, id DESC);
                """
            )
            # The original SQL migration declared numeric timestamps despite
            # the API writing ISO-8601. Upgrade legacy PostgreSQL rows in UTC.
            if conn.postgres:
                columns = {
                    row["column_name"]: row["data_type"]
                    for row in conn.execute(
                        "SELECT column_name, data_type FROM information_schema.columns "
                        "WHERE table_schema = current_schema() AND table_name = ?",
                        (TABLE_NAME,),
                    ).fetchall()
                }
                for name in ("created_at", "updated_at"):
                    if columns[name] == "double precision":
                        conn.execute(
                            f"ALTER TABLE {TABLE_NAME} ALTER COLUMN {name} TYPE TEXT "
                            f"USING to_char(to_timestamp({name}) AT TIME ZONE 'UTC', "
                            """'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')"""
                        )
            else:
                columns = {
                    row["name"]: row["type"]
                    for row in conn.execute(
                        f"PRAGMA table_info({TABLE_NAME})"
                    ).fetchall()
                }
            if "request_hash" not in columns:
                conn.execute(f"ALTER TABLE {TABLE_NAME} ADD COLUMN request_hash TEXT")
                # Only version one is guaranteed to contain the initial schema.
                conn.execute(
                    f"UPDATE {TABLE_NAME} SET request_hash=payload_hash WHERE version=1"
                )

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        payload_raw = row["payload_json"]
        payload = json.loads(payload_raw)
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "tool_name": row["tool_name"],
            "server_url": row["server_url"],
            "scan_status": row["scan_status"],
            "risk_score": row["risk_score"],
            "status": row["status"],
            "version": row["version"],
            "payload_json": payload_raw,
            "payload": payload,
            "payload_hash": row["payload_hash"],
            "request_hash": row["request_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def health_check(self) -> bool:
        """Verify database reachability."""
        with self._db.transaction() as conn:
            row = conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)

    def create(self, record: dict[str, Any]) -> dict[str, Any]:
        """Create a scan or return the same request's existing record."""
        return self.create_or_replay(record)[0]

    @staticmethod
    def validate_replay(existing: dict[str, Any], request_hash: str) -> None:
        if existing["request_hash"] != request_hash:
            raise ReplayConflictError("Idempotency key already belongs to another scan")

    def create_or_replay(self, record: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Check and reserve a tenant key atomically across app processes."""
        now = utc_now_iso()
        item_id = record.get("id") or str(uuid.uuid4())
        payload_json = (
            record["payload_json"]
            if isinstance(record.get("payload_json"), str)
            else canonical_json(record.get("payload", {}))
        )
        params = (
            item_id,
            record["tenant_id"],
            record["idempotency_key"],
            record["tool_name"],
            record["server_url"],
            record["scan_status"],
            float(record["risk_score"]),
            record.get("status", "ACTIVE"),
            int(record.get("version", 1)),
            payload_json,
            record["payload_hash"],
            record["payload_hash"],
            record["audit_checksum"],
            1 if record.get("degraded_fallback_used") else 0,
            record.get("created_at") or now,
            record.get("updated_at") or now,
        )
        with self._db.transaction(f"f02:{record['tenant_id']}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {TABLE_NAME} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (record["tenant_id"], record["idempotency_key"]),
            ).fetchone()
            if existing is not None:
                previous = self._row_to_dict(existing)
                self.validate_replay(previous, record["payload_hash"])
                return previous, True
            conn.execute(
                f"""
                INSERT INTO {TABLE_NAME} (
                    id, tenant_id, idempotency_key, tool_name, server_url,
                    scan_status, risk_score, status, version, payload_json,
                    payload_hash, request_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params,
            )
            row = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, record["tenant_id"]),
            ).fetchone()
            return self._row_to_dict(row), False

    def get_by_id(self, tenant_id: str, item_id: str) -> dict[str, Any] | None:
        """Retrieve a single record scoped to tenant_id."""
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> dict[str, Any] | None:
        """Retrieve a record by (tenant_id, idempotency_key)."""
        with self._db.transaction() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def list_by_tenant(
        self, tenant_id: str, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        """List scan records for a tenant ordered newest first."""
        safe_limit = max(1, min(200, int(limit)))
        safe_offset = max(0, int(offset))
        with self._db.transaction() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, safe_limit, safe_offset),
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def update_with_version(
        self,
        tenant_id: str,
        item_id: str,
        expected_version: int,
        updates: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update a record using optimistic locking on version."""
        with self._db.transaction(f"f02:{tenant_id}") as conn:
            current = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if current is None:
                return None

            new_version = expected_version + 1
            now = utc_now_iso()
            status = updates.get("status", current["status"])
            scan_status = updates.get("scan_status", current["scan_status"])
            risk_score = float(updates.get("risk_score", current["risk_score"]))
            payload_json = updates.get("payload_json", current["payload_json"])
            payload_hash = updates.get("payload_hash", current["payload_hash"])
            audit_checksum = updates.get("audit_checksum", current["audit_checksum"])
            degraded = (
                1
                if updates.get(
                    "degraded_fallback_used",
                    bool(current["degraded_fallback_used"]),
                )
                else 0
            )

            cursor = conn.execute(
                f"""
                UPDATE {TABLE_NAME}
                SET status = ?,
                    scan_status = ?,
                    risk_score = ?,
                    payload_json = ?,
                    payload_hash = ?,
                    audit_checksum = ?,
                    degraded_fallback_used = ?,
                    version = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    status,
                    scan_status,
                    risk_score,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    new_version,
                    now,
                    item_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                raise VersionConflictError(
                    f"Version conflict for item '{item_id}': "
                    f"expected {expected_version}, actual {current['version']}"
                )
            updated = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            return self._row_to_dict(updated) if updated else None

    def delete(self, tenant_id: str, item_id: str) -> bool:
        """Delete a record scoped to tenant_id."""
        with self._db.transaction(f"f02:{tenant_id}") as conn:
            cursor = conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return cursor.rowcount > 0


__all__ = [
    "DANGEROUS_CAPABILITIES",
    "EVENT_SOURCE",
    "EVENT_TOPIC",
    "MCPGatewayRepository",
    "MCPToolScanRequest",
    "MCPToolScanUpdateRequest",
    "OFFLINE_FALLBACK_CODE",
    "ProviderUnavailableError",
    "ScanResult",
    "TABLE_NAME",
    "TenantCircuitBreaker",
    "UnsafeServerURLError",
    "VersionConflictError",
    "build_cloudevent",
    "build_offline_fallback_scan",
    "canonical_json",
    "compute_audit_checksum",
    "compute_payload_hash",
    "scan_mcp_tool",
    "sha256_hex",
    "utc_now_iso",
    "validate_server_url",
    "verify_audit_checksum",
]
