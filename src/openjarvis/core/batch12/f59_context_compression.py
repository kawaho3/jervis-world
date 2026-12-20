"""R38-F59: Context Compression & Token Pruner."""

from __future__ import annotations

import hashlib
import json
import re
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

EVENT_TYPE_F59 = "com.kestrel.r38.context_compression_token_pruner.v1"
_CITATION_RE = re.compile(r"(\[\d+\]|\[source:[^\]]+\])", re.IGNORECASE)
_STOPWORDS = frozenset(
    {
        "the",
        "a",
        "an",
        "and",
        "or",
        "but",
        "in",
        "on",
        "at",
        "to",
        "for",
        "of",
        "with",
        "by",
        "from",
        "as",
        "is",
        "was",
        "are",
        "were",
        "be",
        "been",
        "being",
        "that",
        "this",
        "these",
        "those",
        "it",
        "its",
        "very",
        "really",
        "just",
        "basically",
        "actually",
        "literally",
        "simply",
        "however",
        "therefore",
        "furthermore",
        "moreover",
        "additionally",
        "please",
        "note",
    }
)
_ALLOWED_STATUSES = frozenset({"pruned", "floor_guarded", "archived"})


class ContextPruneRequest(BaseModel):
    chunks: list[str] = Field(..., min_length=1, max_length=200)
    similarity_floor: float = Field(default=0.55, ge=0.1, le=0.98)
    target_reduction_pct: float = Field(default=40.0, ge=5.0, le=85.0)
    dedup_threshold: float = Field(default=0.85, ge=0.5, le=1.0)


class ContextPruneUpdateRequest(BaseModel):
    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)


def _tokenize(text: str) -> list[str]:
    return [tok for tok in text.split() if tok]


def _content_set(text: str) -> set[str]:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", text.lower())
    return {
        tok for tok in cleaned.split() if tok and tok not in _STOPWORDS and len(tok) > 1
    }


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def _dedup_chunks(chunks: list[str], threshold: float) -> list[str]:
    kept: list[str] = []
    kept_sets: list[set[str]] = []
    for raw in chunks:
        chunk = raw.strip()
        if not chunk:
            continue
        cset = _content_set(chunk)
        is_dup = any(_jaccard(cset, prev) >= threshold for prev in kept_sets)
        if not is_dup:
            kept.append(chunk)
            kept_sets.append(cset)
    return kept


def _prune_chunk_tokens(chunk: str, aggressive: bool) -> str:
    tokens = _tokenize(chunk)
    kept: list[str] = []
    for tok in tokens:
        if _CITATION_RE.search(tok):
            kept.append(tok)
            continue
        norm = re.sub(r"[^a-z0-9]", "", tok.lower())
        if norm in _STOPWORDS:
            continue
        if aggressive and len(norm) <= 2 and not norm.isdigit():
            continue
        kept.append(tok)
    return " ".join(kept) if kept else chunk


class ContextCompressionRepository:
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
                CREATE TABLE IF NOT EXISTS jervis_world_context_pruner_f59 (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    source_chunk_count INTEGER NOT NULL,
                    deduped_chunk_count INTEGER NOT NULL,
                    original_tokens INTEGER NOT NULL,
                    pruned_tokens INTEGER NOT NULL,
                    token_reduction_pct DOUBLE PRECISION NOT NULL,
                    similarity_floor DOUBLE PRECISION NOT NULL,
                    measured_similarity DOUBLE PRECISION NOT NULL,
                    citations_preserved_count INTEGER NOT NULL,
                    pruned_text TEXT NOT NULL,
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
                CREATE INDEX IF NOT EXISTS idx_f59_tenant_updated
                    ON jervis_world_context_pruner_f59 (tenant_id, updated_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "source_chunk_count": row["source_chunk_count"],
            "deduped_chunk_count": row["deduped_chunk_count"],
            "original_tokens": row["original_tokens"],
            "pruned_tokens": row["pruned_tokens"],
            "token_reduction_pct": row["token_reduction_pct"],
            "similarity_floor": row["similarity_floor"],
            "measured_similarity": row["measured_similarity"],
            "citations_preserved_count": row["citations_preserved_count"],
            "pruned_text": row["pruned_text"],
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
        payload: ContextPruneRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        non_empty = [c.strip() for c in payload.chunks if c.strip()]
        if not non_empty:
            raise Batch01ValidationError("At least one non-empty chunk is required.")

        original_text = "\n".join(non_empty)
        original_tokens = len(_tokenize(original_text))
        original_cset = _content_set(original_text)
        source_citations = _CITATION_RE.findall(original_text)

        deduped = _dedup_chunks(non_empty, payload.dedup_threshold)
        aggressive = payload.target_reduction_pct >= 35.0
        pruned_chunks = [_prune_chunk_tokens(c, aggressive=aggressive) for c in deduped]
        pruned_text = "\n".join(pruned_chunks)

        # Ensure every source citation anchor survives pruning.
        for anchor in source_citations:
            if anchor not in pruned_text:
                pruned_text = f"{pruned_text} {anchor}".strip()

        measured_similarity = round(
            _jaccard(original_cset, _content_set(pruned_text)), 4
        )
        status = "pruned"
        if measured_similarity < payload.similarity_floor:
            # Back off to dedup-only to honor similarity floor.
            pruned_text = "\n".join(deduped)
            for anchor in source_citations:
                if anchor not in pruned_text:
                    pruned_text = f"{pruned_text} {anchor}".strip()
            measured_similarity = round(
                _jaccard(original_cset, _content_set(pruned_text)), 4
            )
            status = "floor_guarded"

        pruned_tokens = len(_tokenize(pruned_text))
        reduction_pct = round(
            max(0.0, (1.0 - (pruned_tokens / max(1, original_tokens))) * 100.0), 2
        )
        citations_preserved = len(_CITATION_RE.findall(pruned_text))

        safe_payload = {
            "source_chunk_count": len(non_empty),
            "deduped_chunk_count": len(deduped),
            "original_tokens": original_tokens,
            "pruned_tokens": pruned_tokens,
            "token_reduction_pct": reduction_pct,
            "similarity_floor": payload.similarity_floor,
            "measured_similarity": measured_similarity,
            "citations_preserved_count": citations_preserved,
            "zero_external_calls": True,
        }
        payload_json = canonical_json(safe_payload)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                """
                SELECT * FROM jervis_world_context_pruner_f59
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            now = time.time()
            rec_id = f"f59_{uuid.uuid4().hex[:16]}"
            degraded = 1 if tenant_id in self._degraded_tenants else 0
            audit_checksum = hashlib.sha256(
                f"{rec_id}:{tenant_id}:{payload_hash}:{status}".encode("utf-8")
            ).hexdigest()

            conn.execute(
                """
                INSERT INTO jervis_world_context_pruner_f59 (
                    id, tenant_id, idempotency_key, source_chunk_count,
                    deduped_chunk_count, original_tokens, pruned_tokens,
                    token_reduction_pct, similarity_floor, measured_similarity,
                    citations_preserved_count, pruned_text, status, version,
                    payload_json, payload_hash, audit_checksum,
                    degraded_fallback_used, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    len(non_empty),
                    len(deduped),
                    original_tokens,
                    pruned_tokens,
                    reduction_pct,
                    payload.similarity_floor,
                    measured_similarity,
                    citations_preserved,
                    pruned_text,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_context_pruner_f59 WHERE id = ?",
                (rec_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def get(self, tenant_id: str, record_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_context_pruner_f59
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def list_by_tenant(
        self, tenant_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM jervis_world_context_pruner_f59
                WHERE tenant_id = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (tenant_id, clamped),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def update(
        self,
        tenant_id: str,
        record_id: str,
        payload: ContextPruneUpdateRequest,
    ) -> dict[str, Any] | None:
        new_status = payload.status.strip().lower()
        if new_status not in _ALLOWED_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(_ALLOWED_STATUSES)}."
            )
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM jervis_world_context_pruner_f59
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            ).fetchone()
            if row is None:
                return None
            if row["version"] != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"current {row['version']}."
                )
            now = time.time()
            next_version = row["version"] + 1
            new_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{row['payload_hash']}:{new_status}:{next_version}".encode(
                    "utf-8"
                )
            ).hexdigest()
            conn.execute(
                """
                UPDATE jervis_world_context_pruner_f59
                SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_status,
                    next_version,
                    new_checksum,
                    now,
                    tenant_id,
                    record_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_context_pruner_f59 WHERE id = ?",
                (record_id,),
            ).fetchone()
            return self._row_to_dict(updated) if updated is not None else None

    def delete(self, tenant_id: str, record_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM jervis_world_context_pruner_f59
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, record_id),
            )
            return cur.rowcount > 0
