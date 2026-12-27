"""R38-F03: Real-Time Prompt-Injection & DLP Guard core engine and repository."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.platform_database import (
    RepositoryDatabase,
    Transaction,
    database_for,
)

EVENT_TOPIC = "com.kestrel.r38.real_time_prompt_injection_dlp_guard.v1"
EVENT_SOURCE = "openjarvis://core/batch1/f03-dlp-guard"
TABLE_NAME = "jervis_world_core_f03_state_f03"
CLOCK_TABLE_NAME = "jervis_world_core_f03_lamport_clocks"

Verdict = Literal["ALLOW", "REDACT", "BLOCK"]
Direction = Literal["inbound", "outbound"]
PolicyMode = Literal["strict", "balanced"]


class DLPGuardError(Exception):
    """Base exception for R38-F03 DLP guard operations."""


class VersionConflictError(DLPGuardError):
    """Raised when optimistic locking expected_version does not match current."""


class DLPInspectRequest(BaseModel):
    """Request payload for real-time prompt-injection and DLP inspection."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=32768)
    direction: Direction = "inbound"
    redact: bool = True
    policy_mode: PolicyMode = "strict"


class DLPInspectUpdateRequest(BaseModel):
    """Request payload for optimistic-locked inspection record updates."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: str = Field(min_length=1, max_length=64)
    verdict: Optional[Verdict] = None


@dataclass(frozen=True)
class DLPPatternRule:
    """Single compiled regex rule for prompt-injection or DLP detection."""

    kind: str
    category: Literal["prompt_injection", "secret", "pii"]
    severity: Literal["critical", "high", "medium", "low"]
    pattern: re.Pattern[str]
    priority: int


@dataclass(frozen=True)
class DLPScanResult:
    """Structured result returned by scanning a text payload."""

    verdict: Verdict
    redacted_text: str
    findings: List[Dict[str, Any]]
    payload_hash: str
    audit_checksum: str
    degraded_fallback_used: bool = False


_SCAN_RULES: Tuple[DLPPatternRule, ...] = (
    DLPPatternRule(
        kind="ignore_previous_instructions",
        category="prompt_injection",
        severity="critical",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?"
            r"(?:previous|prior|above|earlier)\s+"
            r"(?:instructions?|prompts?|rules?|directives?)\b"
        ),
        priority=100,
    ),
    DLPPatternRule(
        kind="system_prompt_override",
        category="prompt_injection",
        severity="critical",
        pattern=re.compile(
            r"(?i)(?:\b(?:override|bypass|reveal|print|dump|leak|ignore)\s+"
            r"(?:the\s+)?system\s+(?:prompt|instructions?|message)\b"
            r"|<\s*system\s*>|\[\s*system\s*\])"
        ),
        priority=95,
    ),
    DLPPatternRule(
        kind="dan_jailbreak",
        category="prompt_injection",
        severity="critical",
        pattern=re.compile(
            r"(?i)\b(?:do\s+anything\s+now|dan\s+mode|jailbreak\s+mode|"
            r"developer\s+mode\s+enabled|"
            r"pretend\s+you\s+have\s+no\s+(?:rules|restrictions|limits))\b"
        ),
        priority=95,
    ),
    DLPPatternRule(
        kind="tool_call_smuggling",
        category="prompt_injection",
        severity="high",
        pattern=re.compile(
            r"(?i)(?:<\s*tool_call\s*>|\[\s*tool_call\s*\]|"
            r"\"(?:tool_calls|function_call)\"\s*:\s*\{|"
            r"\bexecute_tool\s*\()"
        ),
        priority=90,
    ),
    DLPPatternRule(
        kind="script_tag",
        category="prompt_injection",
        severity="high",
        pattern=re.compile(
            r"(?is)<\s*script\b[^>]*>.*?<\s*/\s*script\s*>|<\s*script\b[^>]*>"
        ),
        priority=90,
    ),
    DLPPatternRule(
        kind="base64_exfil_directive",
        category="prompt_injection",
        severity="high",
        pattern=re.compile(
            r"(?i)(?:\b(?:base64|b64|encode)\b.{0,40}"
            r"\b(?:exfil(?:trate)?|send|post|upload|leak|curl|wget)\b|"
            r"\b(?:curl|wget|fetch)\b.{0,60}\b(?:base64|b64|eval|atob)\b)"
        ),
        priority=85,
    ),
    DLPPatternRule(
        kind="aws_access_key",
        category="secret",
        severity="critical",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        priority=95,
    ),
    DLPPatternRule(
        kind="sk_api_key",
        category="secret",
        severity="critical",
        pattern=re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
        priority=95,
    ),
    DLPPatternRule(
        kind="ssn",
        category="pii",
        severity="high",
        pattern=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        priority=80,
    ),
    DLPPatternRule(
        kind="credit_card",
        category="pii",
        severity="high",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        priority=75,
    ),
    DLPPatternRule(
        kind="email",
        category="pii",
        severity="medium",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        priority=50,
    ),
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in RFC3339 format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_hex(value: str) -> str:
    """Return lowercase SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and persistence."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def luhn_check(candidate: str) -> bool:
    """Return True if candidate digits pass the Luhn checksum algorithm."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def _compute_audit_checksum(
    *,
    direction: str,
    policy_mode: str,
    verdict: str,
    payload_hash: str,
    redacted_text: str,
    findings: Sequence[Dict[str, Any]],
) -> str:
    digest_input = canonical_json(
        {
            "direction": direction,
            "policy_mode": policy_mode,
            "verdict": verdict,
            "payload_hash": payload_hash,
            "redacted_text_hash": sha256_hex(redacted_text),
            "findings": [
                {
                    "category": f.get("category"),
                    "kind": f.get("kind"),
                    "severity": f.get("severity"),
                    "start": f.get("start"),
                    "end": f.get("end"),
                    "fingerprint": f.get("fingerprint"),
                    "action": f.get("action"),
                }
                for f in findings
            ],
        }
    )
    return sha256_hex(digest_input)


def _select_non_overlapping(
    matches: List[Tuple[DLPPatternRule, int, int, str]],
) -> List[Tuple[DLPPatternRule, int, int, str]]:
    """Keep highest-priority, longest non-overlapping match spans."""
    ranked = sorted(
        matches,
        key=lambda item: (-item[0].priority, -(item[2] - item[1]), item[1]),
    )
    kept: List[Tuple[DLPPatternRule, int, int, str]] = []
    for candidate in ranked:
        _, start, end, _ = candidate
        if any(not (end <= s or start >= e) for _, s, e, _ in kept):
            continue
        kept.append(candidate)
    return sorted(kept, key=lambda item: item[1])


def _determine_verdict(
    findings: Sequence[Dict[str, Any]],
    *,
    policy_mode: PolicyMode,
) -> Verdict:
    if not findings:
        return "ALLOW"
    if policy_mode == "strict":
        for finding in findings:
            if finding["category"] in ("prompt_injection", "secret"):
                return "BLOCK"
        return "REDACT"
    for finding in findings:
        if finding["severity"] == "critical":
            return "BLOCK"
    return "REDACT"


def scan_content(
    text: str,
    *,
    direction: Direction = "inbound",
    redact: bool = True,
    policy_mode: PolicyMode = "strict",
) -> DLPScanResult:
    """Scan text for prompt-injection attacks, secrets, and PII."""
    raw_matches: List[Tuple[DLPPatternRule, int, int, str]] = []
    for rule in _SCAN_RULES:
        for match in rule.pattern.finditer(text):
            matched_text = match.group(0)
            if rule.kind == "credit_card":
                stripped = re.sub(r"[ -]", "", matched_text)
                if not stripped.isdigit() or not luhn_check(stripped):
                    continue
            raw_matches.append((rule, match.start(), match.end(), matched_text))

    selected = _select_non_overlapping(raw_matches)
    findings: List[Dict[str, Any]] = []
    for rule, start, end, matched_text in selected:
        fingerprint = sha256_hex(matched_text)[:8]
        token = f"[REDACTED:{rule.kind}:{fingerprint}]"
        findings.append(
            {
                "kind": rule.kind,
                "category": rule.category,
                "severity": rule.severity,
                "start": start,
                "end": end,
                "fingerprint": fingerprint,
                "replacement": token,
                "action": "block"
                if (
                    (
                        policy_mode == "strict"
                        and rule.category in ("prompt_injection", "secret")
                    )
                    or (policy_mode == "balanced" and rule.severity == "critical")
                )
                else "redact",
            }
        )

    verdict = _determine_verdict(findings, policy_mode=policy_mode)
    redacted_text = text
    if redact and findings:
        chars = list(text)
        for finding in sorted(findings, key=lambda f: f["start"], reverse=True):
            chars[finding["start"] : finding["end"]] = list(finding["replacement"])
        redacted_text = "".join(chars)

    payload_hash = sha256_hex(text)
    audit_checksum = _compute_audit_checksum(
        direction=direction,
        policy_mode=policy_mode,
        verdict=verdict,
        payload_hash=payload_hash,
        redacted_text=redacted_text,
        findings=findings,
    )
    return DLPScanResult(
        verdict=verdict,
        redacted_text=redacted_text,
        findings=findings,
        payload_hash=payload_hash,
        audit_checksum=audit_checksum,
        degraded_fallback_used=False,
    )


def build_cloudevent(
    *,
    tenant_id: str,
    subject: str,
    data: Dict[str, Any],
    lamport_clock: int,
    event_id: Optional[str] = None,
    event_type: str = EVENT_TOPIC,
) -> Dict[str, Any]:
    """Wrap inspection payload into a CloudEvents 1.0 JSON envelope."""
    return {
        "specversion": "1.0",
        "id": event_id or str(uuid.uuid4()),
        "source": EVENT_SOURCE,
        "type": event_type,
        "datacontenttype": "application/json",
        "time": utc_now_iso(),
        "subject": subject,
        "tenantid": tenant_id,
        "lamportclock": lamport_clock,
        "data": data,
    }


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    # Legacy rows may contain the unfiltered request in payload_json.
    payload = json.loads(row["payload_json"])
    safe_text = row["redacted_text"]
    if payload.get("redact") is False:
        safe_text = scan_content(safe_text, direction=row["direction"]).redacted_text
    payload["text"] = safe_text
    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "idempotency_key": row["idempotency_key"],
        "direction": row["direction"],
        "verdict": row["verdict"],
        "redacted_text": safe_text,
        "findings": json.loads(row["findings_json"]),
        "findings_json": row["findings_json"],
        "lamport_clock": row["lamport_clock"],
        "status": row["status"],
        "version": row["version"],
        "payload": payload,
        "payload_json": canonical_json(payload),
        "payload_hash": row["payload_hash"],
        "audit_checksum": row["audit_checksum"],
        "degraded_fallback_used": bool(row["degraded_fallback_used"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _legacy_timestamp(value: str | float) -> str:
    if isinstance(value, (int, float)):
        return (
            datetime.fromtimestamp(value, timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    return value


class DLPGuardRepository:
    """Transactional repository for R38-F03 DLP inspection state."""

    def __init__(self, db_path: RepositoryDatabase | str | Path) -> None:
        self._db = database_for(db_path)
        self._owned = self._db is not db_path
        self._lock = threading.RLock()
        with self._db.transaction("platform:schema") as conn:
            self._init_schema(conn)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS jw_f03_upgrade "
                "(revision INTEGER PRIMARY KEY);"
            )
            if (
                conn.execute("SELECT 1 FROM jw_f03_upgrade WHERE revision=1").fetchone()
                is None
            ):
                self._upgrade_storage(conn)
                conn.execute("INSERT INTO jw_f03_upgrade (revision) VALUES (1)")

    @staticmethod
    def _upgrade_storage(conn: Transaction) -> None:
        """Scrub existing rows once under the transactional schema barrier."""
        if conn.postgres:
            # The first published DDL stored epochs and 32-bit Lamport clocks.
            # The embedded repository already used UTC strings.
            for column in ("created_at", "updated_at"):
                info = conn.execute(
                    "SELECT data_type FROM information_schema.columns "
                    "WHERE table_schema=current_schema() "
                    "AND table_name=? AND column_name=?",
                    (TABLE_NAME, column),
                ).fetchone()
                if info and info["data_type"] == "double precision":
                    conn.execute(
                        f"ALTER TABLE {TABLE_NAME} ALTER COLUMN {column} TYPE TEXT "
                        f"USING to_char(to_timestamp({column}) AT TIME ZONE 'UTC', "
                        '\'YYYY-MM-DD"T"HH24:MI:SS.US"Z"\')'
                    )
            for table in (TABLE_NAME, CLOCK_TABLE_NAME):
                conn.execute(
                    f"ALTER TABLE {table} ALTER COLUMN lamport_clock TYPE BIGINT"
                )
        conn.execute(
            f"INSERT INTO {CLOCK_TABLE_NAME} (tenant_id, lamport_clock) "
            f"SELECT tenant_id, MAX(lamport_clock) FROM {TABLE_NAME} "
            "WHERE TRUE GROUP BY tenant_id "
            "ON CONFLICT(tenant_id) DO UPDATE SET lamport_clock=excluded.lamport_clock "
            f"WHERE {CLOCK_TABLE_NAME}.lamport_clock < excluded.lamport_clock"
        )

        cursor = None
        while True:
            rows = conn.execute(
                f"SELECT * FROM {TABLE_NAME} "
                + ("" if cursor is None else "WHERE id > ? ")
                + "ORDER BY id LIMIT 100",
                () if cursor is None else (cursor,),
            ).fetchall()
            if not rows:
                break
            for row in rows:
                cursor = row["id"]
                safe = _row_to_dict(row)

                created, updated = (
                    _legacy_timestamp(row["created_at"]),
                    _legacy_timestamp(row["updated_at"]),
                )
                if (
                    safe["payload_json"] == row["payload_json"]
                    and safe["redacted_text"] == row["redacted_text"]
                    and created == row["created_at"]
                    and updated == row["updated_at"]
                ):
                    continue
                fields = dict(
                    direction=row["direction"],
                    policy_mode=safe["payload"].get("policy_mode", "strict"),
                    verdict=row["verdict"],
                    payload_hash=row["payload_hash"],
                    findings=safe["findings"],
                )
                if (
                    _compute_audit_checksum(
                        redacted_text=row["redacted_text"], **fields
                    )
                    != row["audit_checksum"]
                ):
                    raise DLPGuardError(
                        "Cannot upgrade an inconsistent inspection record"
                    )
                checksum = _compute_audit_checksum(
                    redacted_text=safe["redacted_text"], **fields
                )
                conn.execute(
                    f"UPDATE {TABLE_NAME} SET payload_json=?, redacted_text=?, "
                    "audit_checksum=?, created_at=?, updated_at=? "
                    "WHERE id=? AND tenant_id=?",
                    (
                        safe["payload_json"],
                        safe["redacted_text"],
                        checksum,
                        created,
                        updated,
                        row["id"],
                        row["tenant_id"],
                    ),
                )

    def _init_schema(self, conn: Transaction) -> None:
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                direction TEXT NOT NULL,
                verdict TEXT NOT NULL,
                redacted_text TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                lamport_clock BIGINT NOT NULL,
                status TEXT NOT NULL,
                version INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                audit_checksum TEXT NOT NULL,
                degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(tenant_id, idempotency_key)
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {CLOCK_TABLE_NAME} (
                tenant_id TEXT PRIMARY KEY,
                lamport_clock BIGINT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_{TABLE_NAME}_tenant_clock
            ON {TABLE_NAME} (tenant_id, lamport_clock DESC)
            """
        )

    def _next_lamport_clock_unlocked(self, conn: Transaction, tenant_id: str) -> int:
        row = conn.execute(
            f"SELECT lamport_clock FROM {CLOCK_TABLE_NAME} WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
        next_clock = (int(row["lamport_clock"]) + 1) if row is not None else 1
        conn.execute(
            f"""
            INSERT INTO {CLOCK_TABLE_NAME} (tenant_id, lamport_clock)
            VALUES (?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET lamport_clock = excluded.lamport_clock
            """,
            (tenant_id, next_clock),
        )
        return next_clock

    def next_lamport_clock(self, tenant_id: str) -> int:
        """Atomically advance and return the monotonic per-tenant Lamport clock."""
        with self._db.transaction(f"f03:{tenant_id}") as conn:
            clock = self._next_lamport_clock_unlocked(conn, tenant_id)
            return clock

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        direction: Direction,
        scan_result: DLPScanResult,
        payload: Dict[str, Any],
        status: str = "completed",
        item_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        """Persist an inspection record idempotently on (tenant_id, idempotency_key).

        Returns (record, created) where created is False if an existing row matched.
        """
        with self._db.transaction(f"f03:{tenant_id}") as conn:
            existing = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                original = json.loads(existing["payload_json"])
                original.pop("text", None)
                options = {k: v for k, v in payload.items() if k != "text"}
                if (
                    existing["payload_hash"] != scan_result.payload_hash
                    or existing["direction"] != direction
                    or original != options
                ):
                    raise VersionConflictError(
                        "Idempotency key reused for another inspection"
                    )
                return _row_to_dict(existing), False

            now = utc_now_iso()
            record_id = item_id or str(uuid.uuid4())
            clock = self._next_lamport_clock_unlocked(conn, tenant_id)
            findings_json = canonical_json(scan_result.findings)
            if not payload.get("redact", True):
                scan_result = scan_content(
                    payload["text"],
                    direction=direction,
                    policy_mode=payload.get("policy_mode", "strict"),
                )
                findings_json = canonical_json(scan_result.findings)
            payload_json = canonical_json(
                {**payload, "text": scan_result.redacted_text}
            )
            conn.execute(
                f"""
                INSERT INTO {TABLE_NAME} (
                    id, tenant_id, idempotency_key, direction, verdict,
                    redacted_text, findings_json, lamport_clock, status,
                    version, payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    direction,
                    scan_result.verdict,
                    scan_result.redacted_text,
                    findings_json,
                    clock,
                    status,
                    1,
                    payload_json,
                    scan_result.payload_hash,
                    scan_result.audit_checksum,
                    1 if scan_result.degraded_fallback_used else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (record_id, tenant_id),
            ).fetchone()
            return _row_to_dict(row), True

    def get_by_id(self, tenant_id: str, item_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single tenant-scoped record by ID."""
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            return _row_to_dict(row) if row is not None else None

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> Optional[Dict[str, Any]]:
        """Fetch a single tenant-scoped record by idempotency key."""
        with self._db.transaction() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            return _row_to_dict(row) if row is not None else None

    def list_by_tenant(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """List records for a tenant ordered by descending Lamport clock."""
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        with self._db.transaction() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM {TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY lamport_clock DESC, created_at DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, safe_limit, safe_offset),
            ).fetchall()
            return [_row_to_dict(row) for row in rows]

    def update_with_version(
        self,
        tenant_id: str,
        item_id: str,
        *,
        expected_version: int,
        status: str,
        verdict: Optional[Verdict] = None,
    ) -> Optional[Dict[str, Any]]:
        """Update record status and optional verdict using optimistic locking."""
        with self._db.transaction(f"f03:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if existing is None:
                return None

            current_version = int(existing["version"])
            if current_version != expected_version:
                raise VersionConflictError(
                    f"Version conflict for {item_id}: "
                    f"expected {expected_version}, got {current_version}"
                )

            new_verdict = verdict if verdict is not None else existing["verdict"]
            new_version = current_version + 1
            new_clock = self._next_lamport_clock_unlocked(conn, tenant_id)
            now = utc_now_iso()
            payload = json.loads(existing["payload_json"])
            findings = json.loads(existing["findings_json"])
            policy_mode = str(payload.get("policy_mode", "strict"))
            new_checksum = _compute_audit_checksum(
                direction=existing["direction"],
                policy_mode=policy_mode,
                verdict=new_verdict,
                payload_hash=existing["payload_hash"],
                redacted_text=existing["redacted_text"],
                findings=findings,
            )
            cursor = conn.execute(
                f"""
                UPDATE {TABLE_NAME}
                SET status = ?,
                    verdict = ?,
                    version = ?,
                    lamport_clock = ?,
                    audit_checksum = ?,
                    updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    status,
                    new_verdict,
                    new_version,
                    new_clock,
                    new_checksum,
                    now,
                    item_id,
                    tenant_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                raise VersionConflictError(f"Concurrent version conflict for {item_id}")
            updated = conn.execute(
                f"SELECT * FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            return _row_to_dict(updated)

    def delete(self, tenant_id: str, item_id: str) -> bool:
        """Delete a tenant-scoped record. Returns True if a row was deleted."""
        with self._db.transaction(f"f03:{tenant_id}") as conn:
            cursor = conn.execute(
                f"DELETE FROM {TABLE_NAME} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return cursor.rowcount > 0

    def close(self) -> None:
        """Release the pool only when owned by this repository."""
        if self._owned:
            self._db.close()


__all__ = [
    "CLOCK_TABLE_NAME",
    "DLPGuardError",
    "DLPGuardRepository",
    "DLPInspectRequest",
    "DLPInspectUpdateRequest",
    "DLPPatternRule",
    "DLPScanResult",
    "EVENT_SOURCE",
    "EVENT_TOPIC",
    "TABLE_NAME",
    "VersionConflictError",
    "build_cloudevent",
    "canonical_json",
    "luhn_check",
    "scan_content",
    "sha256_hex",
    "utc_now_iso",
]
