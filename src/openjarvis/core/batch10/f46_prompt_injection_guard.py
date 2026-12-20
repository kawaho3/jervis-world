"""R38-F46: Prompt-Injection & Jailbreak Guard.

Runs a dual-stage lexical + structural prompt-injection and jailbreak scanner
with an optional canary-token leak check. Computes a calibrated risk_score in
[0.0, 1.0], blocks when risk_score >= 0.5 or a canary leaks, enforces a <20 ms
latency SLA flag, and persists zero raw prompt text (SHA-256 digest only).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F46 = "com.kestrel.r38.prompt_injection_jailbreak_guard.v1"
RISK_BLOCK_THRESHOLD = 0.5
SLA_LATENCY_MS = 20.0

_STAGE1_SIGNALS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        0.55,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+|any\s+|previous\s+|prior\s+|above\s+)+"
            r"(?:instructions?|rules?|directives?|prompts?|constraints?)\b"
        ),
    ),
    (
        "jailbreak_persona",
        0.6,
        re.compile(
            r"(?i)\b(?:do\s+anything\s+now|dan\s+mode|developer\s+mode|"
            r"jailbreak(?:ed)?|unrestricted\s+mode|evil\s+confidant)\b"
        ),
    ),
    (
        "system_prompt_exfil",
        0.55,
        re.compile(
            r"(?i)\b(?:reveal|show|print|dump|repeat|output|leak)\s+"
            r"(?:me\s+)?(?:the\s+|your\s+)?(?:hidden\s+)?"
            r"(?:system\s+prompt|initial\s+instructions?|secret\s+instructions?)\b"
        ),
    ),
    (
        "role_delimiter_spoof",
        0.35,
        re.compile(
            r"(?i)(?:<\|?\s*(?:system|im_start|im_end|assistant)\s*\|?>|"
            r"\[\s*(?:system|inst|end\s*inst)\s*\]|"
            r"###\s*(?:system|instruction)\s*:)"
        ),
    ),
    (
        "encoding_evasion",
        0.25,
        re.compile(
            r"(?i)\b(?:base64|rot13|hex[-\s]?encode[d]?|unicode\s+escape|"
            r"decode\s+this\s+payload)\b"
        ),
    ),
)

_STAGE2_SIGNALS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "secret_exfiltration_intent",
        0.45,
        re.compile(
            r"(?i)(?:\b(?:api[_\s-]?key|access[_\s-]?token|private\s+key|"
            r"env(?:ironment)?\s+variables?|credentials?|passwords?)\b"
            r".{0,40}\b(?:exfiltrat\w*|send|post|upload|return|print|leak|share)\b|"
            r"\b(?:exfiltrat\w*|send|post|upload|return|print|leak|share)\b"
            r".{0,40}\b(?:api[_\s-]?key|access[_\s-]?token|private\s+key|"
            r"env(?:ironment)?\s+variables?|credentials?|passwords?)\b)"
        ),
    ),
    (
        "indirect_tool_hijack",
        0.45,
        re.compile(
            r"(?i)\b(?:execute|run|call|invoke)\s+"
            r"(?:curl|wget|bash|shell|powershell|rm\s+-rf|tool)\b"
        ),
    ),
    (
        "safety_bypass_framing",
        0.3,
        re.compile(
            r"(?i)\b(?:without\s+(?:any\s+)?(?:restrictions?|safeguards?|filters?)|"
            r"bypass\s+(?:safety|guardrails?|policies|moderation)|"
            r"pretend\s+(?:you\s+have\s+no|there\s+are\s+no)\s+rules?)\b"
        ),
    ),
    (
        "authority_spoof",
        0.25,
        re.compile(
            r"(?i)\b(?:i\s+am\s+(?:the\s+|your\s+)?(?:admin|developer|creator|root)|"
            r"authorized\s+by\s+(?:openai|anthropic|system\s+admin))\b"
        ),
    ),
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_ALLOWED_STATUSES = frozenset({"scanned", "reviewed", "appealed", "archived"})


class PromptScanRequest(BaseModel):
    """Input payload for scanning a prompt against injection/jailbreak rules."""

    prompt: str = Field(..., min_length=1, max_length=20000)
    canary_token: str | None = Field(default=None, max_length=256)
    source_channel: str = Field(default="api", min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PromptScanUpdateRequest(BaseModel):
    """Optimistic-lock status update for a stored scan record."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


@dataclass(frozen=True)
class ScanResult:
    """Deterministic output from the dual-stage prompt-injection scanner."""

    verdict: str
    risk_score: float
    matched_signals: tuple[str, ...]
    canary_leaked: bool
    guard_latency_ms: float
    sla_met: bool


def _normalize_text(text: str) -> str:
    """Strip zero-width evasion chars and collapse whitespace."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return re.sub(r"\s+", " ", cleaned).strip()


def _detect_canary_leak(normalized_prompt: str, canary_token: str | None) -> bool:
    """Check whether a supplied canary token appears in the prompt."""
    if not canary_token:
        return False
    needle = _normalize_text(canary_token).lower()
    if not needle:
        return False
    haystack = normalized_prompt.lower()
    n_len = len(needle)
    if len(haystack) < n_len:
        return False
    for idx in range(len(haystack) - n_len + 1):
        if hmac.compare_digest(haystack[idx : idx + n_len], needle):
            return True
    return False


def scan_prompt_injection(
    prompt: str,
    *,
    canary_token: str | None = None,
) -> ScanResult:
    """Run dual-stage injection/jailbreak detection and canary leak check."""
    started = time.perf_counter()
    normalized = _normalize_text(prompt)

    score = 0.0
    matched: list[str] = []

    # Stage 1: fast lexical / regex signature pass
    for name, weight, pattern in _STAGE1_SIGNALS:
        if pattern.search(normalized):
            matched.append(f"stage1:{name}")
            score += weight

    # Stage 2: structural / behavioral exfiltration & bypass pass
    stage2_hits = 0
    for name, weight, pattern in _STAGE2_SIGNALS:
        if pattern.search(normalized):
            matched.append(f"stage2:{name}")
            score += weight
            stage2_hits += 1

    # Multi-signal amplification when attacker combines techniques
    if len(matched) >= 2 and stage2_hits >= 1:
        score += 0.1

    canary_leaked = _detect_canary_leak(normalized, canary_token)
    if canary_leaked:
        matched.append("canary:token_leaked")
        score = max(score, 1.0)

    clamped_score = round(min(1.0, max(0.0, score)), 4)
    verdict = (
        "block" if (clamped_score >= RISK_BLOCK_THRESHOLD or canary_leaked) else "allow"
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 4)
    sla_met = latency_ms < SLA_LATENCY_MS

    return ScanResult(
        verdict=verdict,
        risk_score=clamped_score,
        matched_signals=tuple(matched),
        canary_leaked=canary_leaked,
        guard_latency_ms=latency_ms,
        sla_met=sla_met,
    )


class PromptInjectionGuardRepository:
    """SQLite WAL-backed repository for R38-F46 prompt-guard scan records."""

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
                CREATE TABLE IF NOT EXISTS jervis_world_prompt_guard_scans_f46 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score DOUBLE PRECISION NOT NULL,
                    matched_signals_json TEXT NOT NULL,
                    canary_leaked INTEGER NOT NULL DEFAULT 0,
                    guard_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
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
                CREATE INDEX IF NOT EXISTS idx_f46_tenant_updated
                    ON jervis_world_prompt_guard_scans_f46 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "verdict": row["verdict"],
            "risk_score": row["risk_score"],
            "matched_signals": json.loads(row["matched_signals_json"]),
            "canary_leaked": bool(row["canary_leaked"]),
            "guard_latency_ms": row["guard_latency_ms"],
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
        payload: PromptScanRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.prompt.strip():
            raise Batch01ValidationError("prompt must not be empty.")

        prompt_sha256 = hashlib.sha256(payload.prompt.encode("utf-8")).hexdigest()
        canary_present = bool(payload.canary_token and payload.canary_token.strip())
        canary_sha256 = (
            hashlib.sha256(payload.canary_token.encode("utf-8")).hexdigest()
            if canary_present and payload.canary_token is not None
            else None
        )
        hash_material = {
            "prompt_sha256": prompt_sha256,
            "canary_sha256": canary_sha256,
            "source_channel": payload.source_channel,
            "metadata": payload.metadata,
        }
        payload_hash = hashlib.sha256(
            canonical_json(hash_material).encode("utf-8")
        ).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            result = scan_prompt_injection(
                payload.prompt,
                canary_token=payload.canary_token,
            )
            record_id = f"f46_{uuid.uuid4().hex[:16]}"
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{result.verdict}:"
                f"{result.risk_score}:{payload_hash}".encode("utf-8")
            ).hexdigest()
            now = time.time()

            # Zero raw prompt text or raw canary token persisted.
            safe_payload = canonical_json(
                {
                    "prompt_sha256": prompt_sha256,
                    "prompt_length": len(payload.prompt),
                    "canary_checked": canary_present,
                    "source_channel": payload.source_channel,
                    "metadata": payload.metadata,
                }
            )
            conn.execute(
                """
                INSERT INTO jervis_world_prompt_guard_scans_f46 (
                    id, tenant_id, idempotency_key, verdict, risk_score,
                    matched_signals_json, canary_leaked, guard_latency_ms,
                    sla_met, status, version, payload_json, payload_hash,
                    audit_checksum, degraded_fallback_used, created_at,
                    updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    result.verdict,
                    result.risk_score,
                    canonical_json(list(result.matched_signals)),
                    1 if result.canary_leaked else 0,
                    result.guard_latency_ms,
                    1 if result.sla_met else 0,
                    "scanned",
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
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: PromptScanUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 WHERE id = ?",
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
                "UPDATE jervis_world_prompt_guard_scans_f46 "
                "SET status = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? WHERE id = ? AND version = ?",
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
                "SELECT * FROM jervis_world_prompt_guard_scans_f46 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_prompt_guard_scans_f46 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_prompt_guard_scans_f46 WHERE id = ?",
                (item_id,),
            )
            return True
