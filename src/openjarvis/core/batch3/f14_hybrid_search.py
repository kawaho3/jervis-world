"""R38-F14: R24 Hybrid Lexical-Vector Search Adapter (BM25 + Cosine + RRF)."""

from __future__ import annotations

import hmac
import json
import math
import re
import sqlite3
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_auth import sha256_hex
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    database_for,
)

EVENT_TYPE_F14 = "com.kestrel.r38.r24_hybrid_lexical_vector_search_adapter.v1"
ENTITY_F14 = "jervis_world_search_sync_checkpoints_f14"

_TOKEN_RE = re.compile(r"[a-z0-9]+")

_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F14} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    corpus_name TEXT NOT NULL,
    query_text TEXT NOT NULL,
    rrf_k INTEGER NOT NULL DEFAULT 60,
    top_k INTEGER NOT NULL DEFAULT 5,
    result_count INTEGER NOT NULL DEFAULT 0,
    top_doc_id TEXT NOT NULL DEFAULT '',
    top_rrf_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    checkpoint_cursor TEXT NOT NULL,
    results_json TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_f14_tenant_updated
    ON {ENTITY_F14} (tenant_id, updated_at);
"""


class SearchDocument(BaseModel):
    """Candidate document for hybrid lexical-vector retrieval."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1, max_length=256)
    text: str = Field(min_length=1, max_length=200_000)
    embedding: Optional[list[float]] = None


class HybridSearchCreateRequest(BaseModel):
    """Execute a hybrid BM25 + cosine-similarity search with RRF fusion."""

    model_config = ConfigDict(extra="forbid")

    corpus_name: str = Field(default="default", min_length=1, max_length=128)
    query_text: str = Field(min_length=1, max_length=4096)
    query_embedding: Optional[list[float]] = None
    documents: list[SearchDocument] = Field(min_length=1, max_length=1000)
    rrf_k: int = Field(default=60, ge=1, le=1000)
    top_k: int = Field(default=5, ge=1, le=100)
    lexical_weight: float = Field(default=1.0, ge=0.0, le=100.0)
    vector_weight: float = Field(default=1.0, ge=0.0, le=100.0)
    bm25_k1: float = Field(default=1.5, gt=0.0, le=10.0)
    bm25_b: float = Field(default=0.75, ge=0.0, le=1.0)


class HybridSearchUpdateRequest(BaseModel):
    """Optimistic-lock update for a search sync checkpoint."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["SYNCED", "COMPLETED", "DEGRADED", "STALE"]
    corpus_name: Optional[str] = Field(default=None, min_length=1, max_length=128)


def corpus_revision(tenant: str, request: HybridSearchCreateRequest) -> str:
    """Cover content and vectors, independent of ingestion order or query."""
    documents = sorted(request.documents, key=lambda item: item.doc_id)
    return sha256_hex(
        canonical_json(
            [
                tenant,
                request.corpus_name,
                [doc.model_dump(mode="json") for doc in documents],
            ]
        )
    )


def tokenize_terms(text: str) -> list[str]:
    """Tokenize text into lowercase alphanumeric terms."""
    return _TOKEN_RE.findall(text.lower())


def compute_bm25_scores(
    query_text: str,
    documents: list[SearchDocument],
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> dict[str, float]:
    """Compute real Okapi BM25 lexical scores with exact IDF and avgdl norm."""
    n_docs = len(documents)
    if n_docs == 0:
        return {}

    query_terms = tokenize_terms(query_text)
    doc_tokens = [tokenize_terms(doc.text) for doc in documents]
    doc_lengths = [len(tokens) for tokens in doc_tokens]
    avgdl = sum(doc_lengths) / n_docs if n_docs > 0 else 0.0

    term_freqs: list[Counter[str]] = [Counter(tokens) for tokens in doc_tokens]
    doc_freqs: dict[str, int] = {}
    unique_query_terms = set(query_terms)
    for term in unique_query_terms:
        doc_freqs[term] = sum(1 for tf_map in term_freqs if tf_map.get(term, 0) > 0)

    scores: dict[str, float] = {}
    for doc, tf_map, dl in zip(documents, term_freqs, doc_lengths):
        score = 0.0
        if avgdl > 0.0:
            for term in query_terms:
                tf = tf_map.get(term, 0)
                if tf <= 0:
                    continue
                df = doc_freqs.get(term, 0)
                idf = math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)
                denom = tf + k1 * (1.0 - b + b * (dl / avgdl))
                score += idf * (tf * (k1 + 1.0)) / denom
        scores[doc.doc_id] = round(score, 8)
    return scores


def _unit_vector(vector: list[float]) -> list[float]:
    """Scale before squaring so finite inputs cannot overflow or underflow."""
    if not vector or not all(math.isfinite(value) for value in vector):
        raise Batch01ValidationError("Embedding vectors must be non-empty and finite.")
    scale = max(abs(value) for value in vector)
    if scale == 0.0:
        return vector
    scaled = [value / scale for value in vector]
    norm = math.sqrt(math.fsum(value * value for value in scaled))
    return [value / norm for value in scaled]


def _cosine_of_unit_vectors(vec_a: list[float], vec_b: list[float]) -> float:
    if len(vec_a) != len(vec_b):
        raise Batch01ValidationError(
            f"Embedding dimension mismatch: query={len(vec_a)}, doc={len(vec_b)}."
        )
    dot = math.fsum(a * b for a, b in zip(vec_a, vec_b))
    return min(1.0, max(-1.0, dot))


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute cosine similarity between two equal-dimension non-empty vectors."""
    return _cosine_of_unit_vectors(_unit_vector(vec_a), _unit_vector(vec_b))


def compute_cosine_scores(
    query_embedding: Optional[list[float]],
    documents: list[SearchDocument],
) -> dict[str, float]:
    """Validate embedding dimensions and compute cosine similarity per document."""
    if query_embedding is None:
        for doc in documents:
            if doc.embedding is not None and len(doc.embedding) == 0:
                raise Batch01ValidationError(
                    f"Document '{doc.doc_id}' has an empty embedding vector."
                )
        return {doc.doc_id: 0.0 for doc in documents}

    if len(query_embedding) == 0:
        raise Batch01ValidationError("query_embedding must be non-empty.")

    query_unit = _unit_vector(query_embedding)
    scores: dict[str, float] = {}
    for doc in documents:
        if doc.embedding is None:
            scores[doc.doc_id] = 0.0
            continue
        scores[doc.doc_id] = round(
            _cosine_of_unit_vectors(query_unit, _unit_vector(doc.embedding)),
            8,
        )
    return scores


def compute_hybrid_rrf(
    payload: HybridSearchCreateRequest,
    *,
    degraded: bool = False,
) -> tuple[list[dict[str, Any]], str]:
    """Run Okapi BM25 + cosine similarity + Reciprocal Rank Fusion (RRF)."""
    doc_ids = [doc.doc_id for doc in payload.documents]
    if len(doc_ids) != len(set(doc_ids)):
        raise Batch01ValidationError("Duplicate doc_id values are not allowed.")

    bm25_scores = compute_bm25_scores(
        payload.query_text,
        payload.documents,
        k1=payload.bm25_k1,
        b=payload.bm25_b,
    )

    if degraded:
        cosine_scores = {doc.doc_id: 0.0 for doc in payload.documents}
        effective_vec_weight = 0.0
    else:
        cosine_scores = compute_cosine_scores(
            payload.query_embedding,
            payload.documents,
        )
        effective_vec_weight = payload.vector_weight

    # Only positive signals participate in a ranked list. An absent or
    # disabled signal must not confer a rank via alphabetical ordering.
    # Ties within each list remain deterministic (doc_id ascending).
    lexical_order = sorted(
        (
            doc_id
            for doc_id in doc_ids
            if payload.lexical_weight > 0 and bm25_scores[doc_id] > 0
        ),
        key=lambda doc_id: (-bm25_scores[doc_id], doc_id),
    )
    vector_order = sorted(
        (
            doc_id
            for doc_id in doc_ids
            if effective_vec_weight > 0 and cosine_scores[doc_id] > 0
        ),
        key=lambda doc_id: (-cosine_scores[doc_id], doc_id),
    )
    lexical_ranks = {doc_id: idx for idx, doc_id in enumerate(lexical_order, start=1)}
    vector_ranks = {doc_id: idx for idx, doc_id in enumerate(vector_order, start=1)}

    fused: list[dict[str, Any]] = []
    for doc_id in doc_ids:
        lex_rank = lexical_ranks.get(doc_id)
        vec_rank = vector_ranks.get(doc_id)
        if lex_rank is None and vec_rank is None:
            continue
        rrf_score = 0.0
        if lex_rank is not None:
            rrf_score += payload.lexical_weight / (payload.rrf_k + lex_rank)
        if vec_rank is not None:
            rrf_score += effective_vec_weight / (payload.rrf_k + vec_rank)
        fused.append(
            {
                "doc_id": doc_id,
                "bm25_score": bm25_scores[doc_id],
                "cosine_score": cosine_scores[doc_id],
                "lexical_rank": lex_rank,
                "vector_rank": vec_rank,
                "rrf_score": round(rrf_score, 8),
            }
        )

    fused.sort(key=lambda item: (-item["rrf_score"], item["doc_id"]))
    top_results = fused[: payload.top_k]
    status = "DEGRADED" if degraded else "SYNCED"
    return top_results, status


def _hydrate_row(row: sqlite3.Row) -> dict[str, Any]:
    record = dict(row)
    record["results"] = json.loads(str(record["results_json"]))
    return record


class HybridSearchRepository:
    """Transactional repository for R38-F14 search sync checkpoints."""

    def __init__(self, db_path: RepositoryDatabase | Path | str | None = None) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        self.breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
        )
        self.limiter = AdaptiveTokenBucketLimiter(
            capacity=60.0,
            refill_per_second=2.0,
        )
        self._degraded_tenants: set[str] = set()
        with self._db.transaction("platform:schema") as conn:
            conn.executescript(_SCHEMA_SQL)

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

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
        payload: HybridSearchCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)

        with self._db.transaction(f"f14:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F14} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return _hydrate_row(existing), False

            degraded = self.is_tenant_degraded(tenant_id)
            results, status = compute_hybrid_rrf(payload, degraded=degraded)
            checkpoint_cursor = corpus_revision(tenant_id, payload)
            results_json = canonical_json(results)
            result_count = len(results)
            top_doc_id = str(results[0]["doc_id"]) if results else ""
            top_rrf_score = float(results[0]["rrf_score"]) if results else 0.0

            now = time.time()
            rec_id = f"f14_{uuid.uuid4().hex}"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{checkpoint_cursor}:{payload_hash}:1"
            )
            conn.execute(
                f"""
                INSERT INTO {ENTITY_F14}
                    (id, tenant_id, idempotency_key, corpus_name, query_text,
                     rrf_k, top_k, result_count, top_doc_id, top_rrf_score,
                     checkpoint_cursor, results_json, status, version,
                     payload_json, payload_hash, audit_checksum,
                     degraded_fallback_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.corpus_name,
                    payload.query_text,
                    payload.rrf_k,
                    payload.top_k,
                    result_count,
                    top_doc_id,
                    top_rrf_score,
                    checkpoint_cursor,
                    results_json,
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
                f"SELECT * FROM {ENTITY_F14} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return _hydrate_row(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F14} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return _hydrate_row(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                f"SELECT * FROM {ENTITY_F14} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [_hydrate_row(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: HybridSearchUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._db.transaction(f"f14:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F14} WHERE id = ?",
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
            next_ver = current_ver + 1
            corpus_name = payload.corpus_name or str(existing["corpus_name"])
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{corpus_name}:{next_ver}"
            )
            conn.execute(
                f"""
                UPDATE {ENTITY_F14}
                SET status = ?, corpus_name = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
                    corpus_name,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F14} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return _hydrate_row(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._db.transaction(f"f14:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT tenant_id FROM {ENTITY_F14} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            conn.execute(
                f"DELETE FROM {ENTITY_F14} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return True
