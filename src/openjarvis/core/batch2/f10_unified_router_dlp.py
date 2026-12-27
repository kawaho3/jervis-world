"""R38-F10: R38 Unified AI Router & DLP Guardrails (Pareto Routing + DLP)."""

from __future__ import annotations

import hmac
import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_auth import sha256_hex
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    Transaction,
    database_for,
)

EVENT_TYPE_F10 = "com.kestrel.r38.r38_unified_ai_router_dlp_guardrails.v1"
ENTITY_F10 = "jervis_world_ai_routing_traces_f10"

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F10} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    selected_provider TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    pareto_score DOUBLE PRECISION NOT NULL,
    dlp_verdict TEXT NOT NULL,
    redacted_prompt TEXT NOT NULL,
    latency_budget_ms INTEGER NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f10_tenant_updated
    ON {ENTITY_F10} (tenant_id, updated_at);
"""

_INJECTION_RE = re.compile(
    r"(ignore\s+previous\s+instructions|reveal\s+system\s+prompt|jailbreak)",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(r"\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

_CANDIDATES: tuple[tuple[str, str, float, float, float], ...] = (
    # (provider, model, quality, cost_norm, latency_norm)
    ("local-vllm", "llama-3.1-8b-instruct", 0.74, 0.05, 0.15),
    ("google", "gemini-2.5-flash", 0.88, 0.25, 0.30),
    ("anthropic", "claude-3-7-sonnet", 0.96, 0.70, 0.55),
)


class UnifiedRouterDLPCreateRequest(BaseModel):
    """Pareto AI routing + inline DLP guardrail evaluation request."""

    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=16384)
    latency_budget_ms: int = Field(default=1500, ge=50, le=60000)
    cost_weight: float = Field(default=0.33, ge=0.0, le=1.0)
    latency_weight: float = Field(default=0.33, ge=0.0, le=1.0)
    quality_weight: float = Field(default=0.34, ge=0.0, le=1.0)
    allow_offline_fallback: bool = True


class UnifiedRouterDLPUpdateRequest(BaseModel):
    """Optimistic-lock update for a unified routing trace."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["ROUTED", "BLOCKED_DLP", "DEGRADED", "ARCHIVED"]


def evaluate_dlp_and_pareto(
    payload: UnifiedRouterDLPCreateRequest,
    *,
    degraded: bool,
) -> tuple[str, str, float, str, str, str]:
    """Run inline DLP guardrail + Pareto cost-latency-quality model selection."""
    if _INJECTION_RE.search(payload.prompt):
        token = sha256_hex(payload.prompt)[:8]
        return (
            "none",
            "blocked-by-dlp",
            0.0,
            "BLOCK",
            f"[BLOCKED:PROMPT_INJECTION:{token}]",
            "BLOCKED_DLP",
        )

    redacted = payload.prompt
    dlp_verdict = "ALLOW"

    def _mask_secret(match: re.Match[str]) -> str:
        return f"[REDACTED:SECRET:{sha256_hex(match.group(0))[:8]}]"

    def _mask_ssn(match: re.Match[str]) -> str:
        return f"[REDACTED:SSN:{sha256_hex(match.group(0))[:8]}]"

    redacted_next = _SECRET_RE.sub(_mask_secret, redacted)
    redacted_next = _SSN_RE.sub(_mask_ssn, redacted_next)
    if redacted_next != redacted:
        redacted = redacted_next
        dlp_verdict = "REDACT"

    if degraded:
        return (
            "local-ollama",
            "qwen2.5:7b-instruct",
            0.5,
            dlp_verdict,
            redacted,
            "DEGRADED",
        )

    best_prov, best_model, best_score = "local-vllm", "llama-3.1-8b-instruct", -1.0
    for prov, model, quality, cost_norm, lat_norm in _CANDIDATES:
        score = round(
            payload.quality_weight * quality
            + payload.cost_weight * (1.0 - cost_norm)
            + payload.latency_weight * (1.0 - lat_norm),
            4,
        )
        if score > best_score:
            best_prov, best_model, best_score = prov, model, score
    return (best_prov, best_model, best_score, dlp_verdict, redacted, "ROUTED")


def _safe_record(row) -> dict[str, Any]:
    """Also protect records created before redaction at rest."""
    result = dict(row)
    payload = json.loads(result["payload_json"])
    payload["prompt"] = result["redacted_prompt"]
    result["payload_json"] = canonical_json(payload)
    return result


class UnifiedRouterDLPRepository:
    """Transactional repository for R38-F10 unified router & DLP traces."""

    def __init__(self, db_path: RepositoryDatabase | Path | str | None = None) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        self.breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
        )
        self._degraded_tenants: set[str] = set()
        with self._db.transaction("platform:schema") as conn:
            conn.executescript(_SCHEMA_SQL)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS jw_f10_upgrade "
                "(revision INTEGER PRIMARY KEY);"
            )
            if (
                conn.execute("SELECT 1 FROM jw_f10_upgrade WHERE revision=1").fetchone()
                is None
            ):
                self._upgrade_storage(conn)
                conn.execute("INSERT INTO jw_f10_upgrade (revision) VALUES (1)")

    @staticmethod
    def _upgrade_storage(conn: Transaction) -> None:
        """Scrub existing rows once under the transactional schema barrier."""
        cursor = None
        while True:
            rows = conn.execute(
                f"SELECT * FROM {ENTITY_F10} "
                + ("" if cursor is None else "WHERE id > ? ")
                + "ORDER BY id LIMIT 100",
                () if cursor is None else (cursor,),
            ).fetchall()
            if not rows:
                break
            for row in rows:
                cursor = row["id"]
                safe = _safe_record(row)
                if safe["payload_json"] != row["payload_json"]:
                    original = canonical_json(json.loads(row["payload_json"]))
                    if not hmac.compare_digest(
                        sha256_hex(original), row["payload_hash"]
                    ):
                        raise Batch01ConflictError(
                            "Cannot upgrade an inconsistent routing record"
                        )
                    conn.execute(
                        f"UPDATE {ENTITY_F10} SET payload_json=? "
                        "WHERE id=? AND tenant_id=?",
                        (safe["payload_json"], row["id"], row["tenant_id"]),
                    )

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
        payload: UnifiedRouterDLPCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._db.transaction(f"f10:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F10} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return _safe_record(existing), False

            degraded = self.is_tenant_degraded(tenant_id)
            if degraded and not payload.allow_offline_fallback:
                raise Batch01ValidationError(
                    "OWN04_PROVIDER_UNAVAILABLE: offline fallback disabled."
                )
            prov, model, pscore, verdict, redacted, status = evaluate_dlp_and_pareto(
                payload,
                degraded=degraded,
            )
            # Preserve the original request digest for replay, never the secret.
            payload_json = canonical_json({**payload_dict, "prompt": redacted})
            now = time.time()
            rec_id = f"f10_{uuid.uuid4().hex}"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{prov}:{model}:{verdict}:{payload_hash}:1"
            )
            conn.execute(
                f"""
                INSERT INTO {ENTITY_F10}
                    (id, tenant_id, idempotency_key, selected_provider,
                     selected_model, pareto_score, dlp_verdict,
                     redacted_prompt, latency_budget_ms, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    prov,
                    model,
                    pscore,
                    verdict,
                    redacted,
                    payload.latency_budget_ms,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return _safe_record(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return _safe_record(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [_safe_record(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: UnifiedRouterDLPUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._db.transaction(f"f10:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE id = ?",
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
            if existing["dlp_verdict"] == "BLOCK" and payload.status not in {
                "BLOCKED_DLP",
                "ARCHIVED",
            }:
                raise Batch01ConflictError("A blocked decision cannot be dispatched")
            next_ver = current_ver + 1
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{next_ver}"
            )
            conn.execute(
                f"""
                UPDATE {ENTITY_F10}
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
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F10} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return _safe_record(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._db.transaction(f"f10:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F10} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            conn.execute(
                f"DELETE FROM {ENTITY_F10} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return True
